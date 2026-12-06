"""الدخول بـ QR من الموبايل (Cross-device login).

الفكرة: الكمبيوتر يعرض QR ورقم تأكيد، والموبايل (المسجّل دخوله أصلاً) يمسح الـ QR ويؤكد بالبصمة (Passkey)
فيدخل الكمبيوتر بدون كتابة شي.

الحماية:
- سر الكمبيوتر (poll_secret) لا يظهر في الـ QR أبداً، فمن يرى الـ QR لا يستطيع الدخول به، يقدر فقط يعرض شاشة الموافقة.
- رقم التأكيد (number matching) ضد خداع الـ QR: الموافق لازم يكتب الرقم الظاهر على الكمبيوتر الذي أمامه.
- الموافقة تتطلب بصمة Passkey (أو كلمة المرور للحسابات القديمة)، مو مجرد جلسة مفتوحة.
- الطلب يُستهلك مرة وحدة بشكل ذرّي، ويبطل بعد دقيقتين، و5 محاولات خاطئة للرقم تلغيه.
- نخزّن بصمات SHA-256 للأسرار فقط.
"""
import hashlib
import hmac
import secrets
import time
from datetime import timedelta

try:
    import segno
except ImportError:      # المكتبة ناقصة: يبقى المشروع يعمل ويتعطل خيار QR فقط
    segno = None
from flask import flash, jsonify, redirect, render_template, request, session, url_for
from webauthn import base64url_to_bytes, generate_authentication_options, verify_authentication_response
from webauthn.helpers.exceptions import InvalidAuthenticationResponse
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from database import Credential, QrLogin, User, db, open_session, utc_now
from passkeys import ORIGIN, RP_ID, error, json_options, remember_challenge, take_challenge
from security import RateLimiter

QR_TTL_SECONDS = 120
MAX_CODE_TRIES = 5


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def qr_svg(url):
    """يرجع SVG جاهز للـ QR (بدون style مضمّن حتى لا تمنعه سياسة CSP)."""
    if segno is None:
        raise RuntimeError('segno is not installed: run python -m pip install -r requirements.txt')
    import io
    buf = io.BytesIO()
    segno.make(url, error='m').save(buf, kind='svg', scale=6, border=2, dark='#0b1b3a', light='#ffffff',
                                    xmldecl=False, svgns=True, nl=False)
    return buf.getvalue().decode('utf-8')


def init_qr_login(app, deps):
    start_limiter = RateLimiter(max_attempts=12, window_seconds=300)
    poll_limiter = RateLimiter(max_attempts=600, window_seconds=300)
    app.extensions['qr_start_limiter'] = start_limiter

    def purge():
        QrLogin.query.filter(QrLogin.expires_at < utc_now() - timedelta(hours=1)).delete()
        db.session.commit()

    def get_row(token):
        if not token or len(token) > 80:
            return None
        return QrLogin.query.filter_by(approve_hash=sha(token)).first()

    def live(row):
        return row is not None and row.status == 'pending' and row.expires_at > utc_now()

    # ------------------------------------------------ الكمبيوتر (طالب الدخول)
    @app.route('/qr/start', methods=['POST'])
    def qr_start():
        ip = deps.client_ip()
        if start_limiter.is_blocked(ip):
            return error('محاولات كثيرة. انتظر قليلاً.', 429)
        if segno is None:
            return error('خدمة QR غير متاحة: ثبّت المكتبات بالأمر python -m pip install -r requirements.txt', 503)
        start_limiter.record(ip)
        purge()
        poll_secret = secrets.token_urlsafe(32)
        approve_token = secrets.token_urlsafe(32)
        code = f'{secrets.randbelow(90) + 10}'
        db.session.add(QrLogin(poll_hash=sha(poll_secret), approve_hash=sha(approve_token), code=code,
                               device=deps.device_label(), ip=ip,
                               expires_at=utc_now() + timedelta(seconds=QR_TTL_SECONDS)))
        db.session.commit()
        url = request.host_url.rstrip('/') + url_for('qr_approve_page', token=approve_token)
        resp = jsonify(ok=True, poll_secret=poll_secret, code=code, expires_in=QR_TTL_SECONDS, svg=qr_svg(url))
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    @app.route('/qr/poll', methods=['POST'])
    def qr_poll():
        ip = deps.client_ip()
        if poll_limiter.is_blocked(ip):
            return error('محاولات كثيرة. انتظر قليلاً.', 429)
        poll_limiter.record(ip)
        body = request.get_json(silent=True) or {}
        secret = body.get('poll_secret')
        row = QrLogin.query.filter_by(poll_hash=sha(secret)).first() if isinstance(secret, str) and len(secret) < 80 else None
        now = utc_now()
        if row is None or row.status == 'used' or row.expires_at < now - timedelta(seconds=5):
            return jsonify(status='expired')
        if row.status == 'denied':
            return jsonify(status='denied')
        if row.status == 'pending':
            if row.expires_at < now:
                return jsonify(status='expired')
            return jsonify(status='pending')
        # approved: استهلاك ذرّي لمرة واحدة
        claimed = (QrLogin.query.filter(QrLogin.id == row.id, QrLogin.status == 'approved')
                   .update({'status': 'used'}, synchronize_session=False))
        db.session.commit()
        user = User.query.get(row.user_id) if claimed == 1 else None
        if user is None or (user.locked_until and user.locked_until > now):
            return jsonify(status='denied')
        session.clear()
        session.permanent = True
        session['user_id'] = user.id
        session['login_at'] = int(time.time())
        open_session(user.id, deps.device_label())
        deps.log_activity(user.id, 'login_qr', row.device)
        resp = jsonify(status='ok', redirect=url_for('dashboard'))
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    # ------------------------------------------------ الموبايل (الموافق)
    @app.route('/qr/approve/<token>')
    def qr_approve_page(token):
        user = deps.current_user()
        if user is None:
            flash('سجّل دخولك بالموبايل أولاً (بالـ Passkey)، وبعدها امسح الـ QR مرة ثانية.', 'info')
            return redirect(url_for('login'))
        row = get_row(token)
        if not live(row):
            return render_template('qr_approve.html', row=None, token=token, has_passkey=False), 404
        resp = app.make_response(render_template('qr_approve.html', row=row, token=token,
                                                 has_passkey=bool(user.credentials) and user.biometric_enabled, when=row.created_at))
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    @app.route('/qr/approve/<token>/options', methods=['POST'])
    @deps.login_required
    def qr_approve_options(token):
        user = deps.current_user()
        row = get_row(token)
        if not live(row):
            return error('انتهت صلاحية الطلب.', 410)
        code = str((request.get_json(silent=True) or {}).get('code', '')).strip()
        row.attempts = (row.attempts or 0) + 1
        if not hmac.compare_digest(code, row.code):
            if row.attempts >= MAX_CODE_TRIES:
                row.status = 'denied'
            db.session.commit()
            return error('الرقم غير مطابق للظاهر على الكمبيوتر.', 403)
        db.session.commit()
        session['qr_ok'] = dict(h=row.approve_hash, at=time.time())
        creds = Credential.query.filter_by(user_id=user.id).all() if user.biometric_enabled else []
        if not creds:
            return jsonify(method='password')
        options = generate_authentication_options(
            rp_id=RP_ID, user_verification=UserVerificationRequirement.REQUIRED,
            allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id)) for c in creds])
        remember_challenge('qr_approve', options.challenge, h=row.approve_hash)
        return json_options(options)

    @app.route('/qr/approve/<token>/verify', methods=['POST'])
    @deps.login_required
    def qr_approve_verify(token):
        user = deps.current_user()
        row = get_row(token)
        if not live(row):
            return error('انتهت صلاحية الطلب.', 410)
        ok_flag = session.get('qr_ok')
        if not ok_flag or ok_flag.get('h') != row.approve_hash or time.time() - ok_flag['at'] > QR_TTL_SECONDS:
            return error('أدخل رقم التأكيد أول.', 403)
        body = request.get_json(silent=True) or {}
        if user.credentials and user.biometric_enabled:
            pending = take_challenge('qr_approve')
            credential = body.get('credential')
            if not pending or pending.get('h') != row.approve_hash or not isinstance(credential, dict):
                return error('انتهت صلاحية العملية. حاول من جديد.')
            stored = Credential.query.filter_by(credential_id=str(credential.get('id', '')), user_id=user.id).first()
            if stored is None:
                return error('هذا الـ Passkey لا يخص حسابك.', 401)
            try:
                verified = verify_authentication_response(
                    credential=credential, expected_challenge=base64url_to_bytes(pending['challenge']),
                    expected_rp_id=RP_ID, expected_origin=ORIGIN,
                    credential_public_key=base64url_to_bytes(stored.public_key),
                    credential_current_sign_count=stored.sign_count or 0, require_user_verification=True)
            except (InvalidAuthenticationResponse, ValueError, KeyError):
                return error('فشل التحقق من الـ Passkey.', 401)
            stored.sign_count = verified.new_sign_count
            stored.last_used_at = utc_now()
        else:
            password = body.get('password', '')
            if not (user.password_login_enabled and isinstance(password, str)
                    and deps.verify_master(password, user.master_password_hash)):
                return error('كلمة المرور غير صحيحة.', 401)
        session.pop('qr_ok', None)
        approved = (QrLogin.query.filter(QrLogin.id == row.id, QrLogin.status == 'pending',
                                         QrLogin.expires_at > utc_now())
                    .update({'status': 'approved', 'user_id': user.id}, synchronize_session=False))
        db.session.commit()
        if approved != 1:
            return error('انتهت صلاحية الطلب.', 410)
        deps.log_activity(user.id, 'qr_approve', row.device)
        return jsonify(ok=True)

    @app.route('/qr/approve/<token>/deny', methods=['POST'])
    @deps.login_required
    def qr_approve_deny(token):
        user = deps.current_user()
        row = get_row(token)
        if live(row):
            row.status = 'denied'
            db.session.commit()
            deps.log_activity(user.id, 'qr_deny', row.device)
        return jsonify(ok=True)
