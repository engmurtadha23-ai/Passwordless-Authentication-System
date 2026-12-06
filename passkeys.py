"""الدخول بدون كلمة مرور: Passkeys (WebAuthn) + رموز استرجاع.

المفتاح الخاص لا يغادر جهاز المستخدم أبداً (بصمة / PIN ويندوز / مفتاح أمان)،
والخادم يخزّن المفتاح العام فقط، فحتى لو تسربت قاعدة البيانات لا يمكن انتحال الدخول.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from types import SimpleNamespace

from flask import Response, flash, jsonify, redirect, render_template, request, session, url_for
from webauthn import (base64url_to_bytes, generate_authentication_options, generate_registration_options,
                      options_to_json, verify_authentication_response, verify_registration_response)
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import (AuthenticatorAttachment, AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

from database import Credential, RecoveryCode, User, db, open_session, utc_now
from security import RateLimiter

RP_NAME = 'Passwordless Authentication System'
RP_ID = os.environ.get('PM_RP_ID', 'localhost')
ORIGIN = os.environ.get('PM_ORIGIN', 'http://localhost:5000')

CHALLENGE_TTL = 300  # ثواني
from contact import validate_contact

USERNAME_RE = re.compile(r'[A-Za-z0-9_.\-]{3,40}')
CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'  # بدون أحرف متشابهة (0/O و1/I/L)
CODE_COUNT = 8

passkey_limiter = RateLimiter(max_attempts=20, window_seconds=300)
recovery_limiter = RateLimiter(max_attempts=5, window_seconds=300)


# ---------------------------------------------------------------- أدوات

def b64(data):
    return bytes_to_base64url(data)


def user_handle(secret_key, username):
    """معرّف مستخدم عشوائي المظهر (32 بايت) محسوب من اسم المستخدم، لا يكشف أي بيانات."""
    return hmac.new(secret_key.encode(), b'user-handle:' + username.lower().encode(), hashlib.sha256).digest()


def hash_code(secret_key, code):
    normalized = re.sub(r'[^A-Z0-9]', '', code.upper())
    return hmac.new(secret_key.encode(), b'recovery:' + normalized.encode(), hashlib.sha256).hexdigest()


def issue_recovery_codes(secret_key, user):
    """يلغي الرموز القديمة ويولّد رموزاً جديدة، ويرجعها كنص (تُعرض مرة واحدة فقط)."""
    RecoveryCode.query.filter_by(user_id=user.id).delete()
    codes = []
    for _ in range(CODE_COUNT):
        raw = ''.join(secrets.choice(CODE_ALPHABET) for _ in range(10))
        codes.append(f'{raw[:5]}-{raw[5:]}')
        db.session.add(RecoveryCode(user_id=user.id, code_hash=hash_code(secret_key, raw)))
    return codes


def remember_challenge(key, challenge, **extra):
    session[key] = dict(challenge=b64(challenge), at=time.time(), **extra)


def take_challenge(key):
    data = session.pop(key, None)
    if not data or time.time() - data['at'] > CHALLENGE_TTL:
        return None
    return data


def json_options(options):
    return Response(options_to_json(options), mimetype='application/json')


def error(message, status=400):
    return jsonify(ok=False, error=message), status


def init_passkeys(app, deps):
    """يسجّل مسارات الدخول بدون كلمة مرور على التطبيق. deps: دوال مساعدة من app.py."""
    secret = lambda: app.config['SECRET_KEY']  # noqa: E731

    def start_session(user):
        session.clear()
        session.permanent = True
        session['user_id'] = user.id
        session['login_at'] = int(time.time())
        open_session(user.id, deps.device_label())

    def selection(platform=False):
        # platform=True: نطلب مصادقاً مدمجاً بهذا الجهاز (Windows Hello: وجه/بصمة، Face ID، فتح الوجه)
        return AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM if platform else None,
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED)

    # ------------------------------------------------ تسجيل حساب جديد بدون كلمة مرور

    @app.route('/passkey/signup/options', methods=['POST'])
    def passkey_signup_options():
        if deps.signup_limiter.is_blocked(deps.client_ip()):
            return error('محاولات كثيرة. حاول لاحقاً.', 429)
        body = request.get_json(silent=True) or {}
        username = str(body.get('username', '')).strip()
        if not USERNAME_RE.fullmatch(username):
            return error('اسم المستخدم 3-40 حرف: أحرف إنكليزية وأرقام و _ . - فقط.')
        if User.query.filter(db.func.lower(User.username) == username.lower()).first():
            deps.signup_limiter.record(deps.client_ip())
            return error('اسم المستخدم مستخدم من قبل.')

        email, phone, problem = validate_contact(User, db, body.get('email'), body.get('phone'))
        if problem:
            return error(problem)

        options = generate_registration_options(
            rp_id=RP_ID, rp_name=RP_NAME, user_name=username, user_display_name=username,
            user_id=user_handle(secret(), username), authenticator_selection=selection(platform=True))
        remember_challenge('pk_signup', options.challenge, username=username, email=email, phone=phone)
        return json_options(options)

    @app.route('/passkey/signup/verify', methods=['POST'])
    def passkey_signup_verify():
        pending = take_challenge('pk_signup')
        body = request.get_json(silent=True) or {}
        if not pending or 'credential' not in body:
            return error('انتهت صلاحية العملية. ابدأ من جديد.')
        username = pending['username']
        if User.query.filter(db.func.lower(User.username) == username.lower()).first():
            return error('اسم المستخدم مستخدم من قبل.')
        try:
            verified = verify_registration_response(
                credential=body['credential'], expected_challenge=base64url_to_bytes(pending['challenge']),
                expected_rp_id=RP_ID, expected_origin=ORIGIN, require_user_verification=True)
        except (InvalidRegistrationResponse, ValueError, KeyError):
            return error('تعذر التحقق من الـ Passkey.')

        email, phone, problem = validate_contact(User, db, pending.get('email'), pending.get('phone'))
        if problem:
            return error(problem)

        user = User(username=username, master_password_hash=deps.hash_master(secrets.token_urlsafe(32)),
                    has_password=False, email=email, phone=phone)
        db.session.add(user)
        db.session.flush()
        db.session.add(Credential(
            user_id=user.id, credential_id=b64(verified.credential_id), public_key=b64(verified.credential_public_key),
            sign_count=verified.sign_count, name=(str(body.get('name') or 'Passkey'))[:80],
            transports=','.join(body['credential'].get('response', {}).get('transports', []) or [])[:100]))
        codes = issue_recovery_codes(secret(), user)
        db.session.commit()
        deps.log_activity(user.id, 'signup_passkey')
        start_session(user)
        return jsonify(ok=True, recovery_codes=codes, redirect=url_for('dashboard'))

    # ------------------------------------------------ إضافة Passkey لحساب موجود

    @app.route('/passkey/add/options', methods=['POST'])
    @deps.login_required
    def passkey_add_options():
        user = deps.current_user()
        platform = bool((request.get_json(silent=True) or {}).get('platform'))
        options = generate_registration_options(
            rp_id=RP_ID, rp_name=RP_NAME, user_name=user.username, user_display_name=user.username,
            user_id=user_handle(secret(), user.username), authenticator_selection=selection(platform),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id))
                                 for c in user.credentials])
        remember_challenge('pk_add', options.challenge)
        return json_options(options)

    @app.route('/passkey/add/verify', methods=['POST'])
    @deps.login_required
    def passkey_add_verify():
        user = deps.current_user()
        pending = take_challenge('pk_add')
        body = request.get_json(silent=True) or {}
        if not pending or 'credential' not in body:
            return error('انتهت صلاحية العملية. ابدأ من جديد.')
        try:
            verified = verify_registration_response(
                credential=body['credential'], expected_challenge=base64url_to_bytes(pending['challenge']),
                expected_rp_id=RP_ID, expected_origin=ORIGIN, require_user_verification=True)
        except (InvalidRegistrationResponse, ValueError, KeyError):
            return error('تعذر التحقق من الـ Passkey.')

        cred_id = b64(verified.credential_id)
        if Credential.query.filter_by(credential_id=cred_id).first():
            return error('هذا الـ Passkey مسجّل من قبل.')
        name = (str(body.get('name') or '').strip() or f'Passkey {len(user.credentials) + 1}')[:80]
        db.session.add(Credential(
            user_id=user.id, credential_id=cred_id, public_key=b64(verified.credential_public_key),
            sign_count=verified.sign_count, name=name,
            transports=','.join(body['credential'].get('response', {}).get('transports', []) or [])[:100]))
        db.session.commit()
        deps.log_activity(user.id, 'passkey_add', name)
        return jsonify(ok=True)

    @app.route('/passkey/delete/<int:cred_pk>', methods=['POST'])
    @deps.login_required
    def passkey_delete(cred_pk):
        user = deps.current_user()
        cred = db.session.get(Credential, cred_pk)
        if cred is None or cred.user_id != user.id:
            return render_template('error.html', code=404, message='الصفحة غير موجودة.'), 404
        if len(user.credentials) <= 1 and not user.password_login_enabled:
            flash('لا يمكن حذف آخر Passkey لحساب بدون كلمة مرور، حتى ما تنقفل خارج حسابك. أضف Passkey ثاني أولاً.', 'error')
            return redirect(url_for('security'))
        name = cred.name
        db.session.delete(cred)
        db.session.commit()
        deps.log_activity(user.id, 'passkey_remove', name)
        flash('تم حذف الـ Passkey.', 'success')
        return redirect(url_for('security'))

    # ------------------------------------------------ الدخول بـ Passkey (بدون اسم مستخدم)

    @app.route('/passkey/login/options', methods=['POST'])
    def passkey_login_options():
        if passkey_limiter.is_blocked(deps.client_ip()):
            return error('محاولات كثيرة. انتظر قليلاً.', 429)
        options = generate_authentication_options(
            rp_id=RP_ID, user_verification=UserVerificationRequirement.REQUIRED)
        remember_challenge('pk_login', options.challenge)
        return json_options(options)

    @app.route('/passkey/login/verify', methods=['POST'])
    def passkey_login_verify():
        ip = deps.client_ip()
        if passkey_limiter.is_blocked(ip):
            return error('محاولات كثيرة. انتظر قليلاً.', 429)
        pending = take_challenge('pk_login')
        body = request.get_json(silent=True) or {}
        credential = body.get('credential')
        if not pending or not isinstance(credential, dict):
            return error('انتهت صلاحية العملية. حاول من جديد.')

        passkey_limiter.record(ip)
        stored = Credential.query.filter_by(credential_id=str(credential.get('id', ''))).first()
        if stored is None:
            return error('هذا الـ Passkey غير مسجّل.', 401)
        if not stored.owner.biometric_enabled:
            return error('الدخول بالبصمة/الوجه موقوف بحسابك. ادخل بكلمة المرور ثم فعّله من صفحة الأمان.', 403)
        try:
            verified = verify_authentication_response(
                credential=credential, expected_challenge=base64url_to_bytes(pending['challenge']),
                expected_rp_id=RP_ID, expected_origin=ORIGIN,
                credential_public_key=base64url_to_bytes(stored.public_key),
                credential_current_sign_count=stored.sign_count or 0, require_user_verification=True)
        except (InvalidAuthenticationResponse, ValueError, KeyError):
            return error('فشل التحقق من الـ Passkey.', 401)

        handle = (credential.get('response') or {}).get('userHandle')
        if handle and not hmac.compare_digest(
                base64url_to_bytes(handle), user_handle(secret(), stored.owner.username)):
            return error('فشل التحقق من الـ Passkey.', 401)

        stored.sign_count = verified.new_sign_count
        stored.last_used_at = utc_now()
        db.session.commit()
        passkey_limiter.reset(ip)
        deps.log_activity(stored.user_id, 'login_passkey', stored.name)
        start_session(stored.owner)
        return jsonify(ok=True, redirect=url_for('dashboard'))

    # ------------------------------------------------ رموز الاسترجاع

    @app.route('/recover', methods=['GET', 'POST'])
    def recover():
        if deps.current_user():
            return redirect(url_for('dashboard'))
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            code = request.form.get('code', '')
            key = f'{deps.client_ip()}|{username.lower()}'
            if recovery_limiter.is_blocked(key):
                flash(f'محاولات كثيرة. انتظر {recovery_limiter.retry_after(key)} ثانية.', 'error')
                return render_template('recover.html', username=username), 429

            user = User.query.filter(db.func.lower(User.username) == username.lower()).first()
            matched = None
            wanted = hash_code(secret(), code)
            if user:
                for item in RecoveryCode.query.filter_by(user_id=user.id, used_at=None).all():
                    if hmac.compare_digest(item.code_hash, wanted):
                        matched = item
            if matched:
                matched.used_at = utc_now()
                db.session.commit()
                recovery_limiter.reset(key)
                deps.log_activity(user.id, 'recovery_login')
                start_session(user)
                flash('دخلت برمز استرجاع. سجّل Passkey جديد الآن وولّد رموز جديدة.', 'info')
                return redirect(url_for('security'))

            recovery_limiter.record(key)
            if user:
                deps.log_activity(user.id, 'login_failed', f'رمز استرجاع خاطئ · IP: {deps.client_ip()}')
            flash('اسم المستخدم أو رمز الاسترجاع غير صحيح.', 'error')
            return render_template('recover.html', username=username), 401
        return render_template('recover.html')

    @app.route('/recovery/regenerate', methods=['POST'])
    @deps.login_required
    def recovery_regenerate():
        user = deps.current_user()
        codes = issue_recovery_codes(secret(), user)
        db.session.commit()
        deps.log_activity(user.id, 'recovery_regen')
        return jsonify(ok=True, recovery_codes=codes)

    # ------------------------------------------------ صفحة الأمان

    @app.route('/security/biometric', methods=['POST'])
    @deps.login_required
    def biometric_toggle():
        user = deps.current_user()
        enable = request.form.get('enable') == '1'
        if not enable and not user.password_login_enabled:
            flash('ما تكدر توقف الدخول بالبصمة لأن حسابك بدون كلمة مرور، وتنقفل عنه.', 'error')
            return redirect(url_for('security'))
        user.biometric_login = enable
        db.session.commit()
        deps.log_activity(user.id, 'biometric_on' if enable else 'biometric_off')
        flash('تم تفعيل الدخول بالبصمة/الوجه.' if enable else 'تم إيقاف الدخول بالبصمة/الوجه. الـ Passkeys محفوظة وتقدر ترجّعه بأي وقت.', 'success')
        return redirect(url_for('security'))

    @app.route('/security')
    @deps.login_required
    def security():
        user = deps.current_user()
        remaining = RecoveryCode.query.filter_by(user_id=user.id, used_at=None).count()
        return render_template('security.html', credentials=user.credentials, remaining_codes=remaining)

    return SimpleNamespace(issue_recovery_codes=lambda user: issue_recovery_codes(secret(), user))
