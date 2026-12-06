"""الصفحة الرئيسية (لوحة الأيقونات)، والإعدادات، والصورة الشخصية لكل حساب."""
import io
import os

from datetime import timedelta

from flask import abort, flash, session, make_response, redirect, render_template, request, send_file, url_for
from PIL import Image, ImageOps, UnidentifiedImageError

from config import DATA_DIR
from contact import validate_contact
from extras import score_level, security_score
from security import RateLimiter
from database import (ActivityLog, Credential, ExtToken, Password, PhoneOtp, RecoveryCode, QrLogin, SharedSecret, TotpItem, UserSession,
                      ZkEntry, ZkVault, ZkWrap, close_session, utc_now, User, db)

AVATAR_DIR = os.path.join(DATA_DIR, 'avatars')
AVATAR_SIZE = 256
MAX_AVATAR_BYTES = 2 * 1024 * 1024
ALLOWED_FORMATS = {'PNG', 'JPEG', 'WEBP', 'GIF'}
Image.MAX_IMAGE_PIXELS = 25_000_000   # حماية من الصور الضخمة (decompression bomb)


def clean(value, limit):
    return ' '.join((value or '').split())[:limit]


def avatar_path(user_id):
    return os.path.join(AVATAR_DIR, f'{int(user_id)}.png')


def process_avatar(raw):
    """يتحقق أن الملف صورة حقيقية، ويقصها مربعة، ويعيد ترميزها PNG (يحذف أي بيانات مخفية)."""
    try:
        probe = Image.open(io.BytesIO(raw))
        probe.verify()
        img = Image.open(io.BytesIO(raw))
        if img.format not in ALLOWED_FORMATS:
            return None
        img = ImageOps.exif_transpose(img).convert('RGBA')
        img = ImageOps.fit(img, (AVATAR_SIZE, AVATAR_SIZE), Image.LANCZOS)
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError):
        return None
    out = io.BytesIO()
    img.save(out, 'PNG', optimize=True)
    return out.getvalue()


def initials_svg(name):
    letter = (name or '?').strip()[:1].upper() or '?'
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" fill="#1d4ed8"/>'
            f'<text x="50" y="50" dy=".35em" text-anchor="middle" font-family="Arial,sans-serif" font-size="46" fill="#fff">{letter}</text></svg>')


def init_account(app, deps):
    app.config['MAX_CONTENT_LENGTH'] = max(app.config.get('MAX_CONTENT_LENGTH') or 0, MAX_AVATAR_BYTES + 16384)

    @app.route('/tips')
    @deps.login_required
    def tips_page():
        return render_template('tips.html')

    @app.route('/dashboard')
    @deps.login_required
    def dashboard():
        user = deps.current_user()
        counts = {
            'passwords': Password.query.filter_by(user_id=user.id).count(),
            'totp': TotpItem.query.filter_by(user_id=user.id).count(),
            'zk': ZkEntry.query.filter_by(user_id=user.id).count(),
            'passkeys': len(user.credentials),
        }
        # تنبيه (مرة واحدة) إذا قُفل الدخول بكلمة المرور على حسابك خلال آخر 24 ساعة
        lock = (ActivityLog.query.filter_by(user_id=user.id, action='account_locked')
                .order_by(ActivityLog.id.desc()).first())
        if lock and lock.id != session.get('lock_seen') and utc_now() - lock.created_at < timedelta(hours=24):
            flash('تنبيه: قُفل الدخول بكلمة المرور على حسابك مؤقتاً بعد محاولات فاشلة كثيرة. '
                  'راجع سجل النشاط، وغيّر كلمة المرور إذا لم تكن أنت.', 'error')
            session['lock_seen'] = lock.id
        score, factors = security_score(user, deps.safe_decrypt, utc_now())
        level, tone = score_level(score)
        todo = [f for f in factors if f[1] < f[2]]
        todo.sort(key=lambda f: f[1] - f[2])
        return render_template('dashboard.html', counts=counts, score=score, level=level, tone=tone,
                               ring=min(100, int(round(score / 5.0)) * 5), todo=todo[:3],
                               ask_biometric=(counts['passkeys'] == 0))

    pw_limiter = RateLimiter(max_attempts=5, window_seconds=300)

    @app.route('/settings/lock', methods=['POST'])
    @deps.login_required
    def settings_lock():
        user = deps.current_user()
        try:
            attempts, minutes = int(request.form.get('lock_attempts', '')), int(request.form.get('lock_minutes', ''))
        except ValueError:
            abort(400)
        if attempts not in (3, 5, 10, 20) or minutes not in (5, 15, 60, 240):
            abort(400)
        user.lock_attempts, user.lock_minutes = attempts, minutes
        db.session.commit()
        deps.log_activity(user.id, 'profile_update', 'lock settings')
        flash('تم حفظ إعدادات قفل الحساب.', 'success')
        return redirect(url_for('settings'))

    @app.route('/settings/unlock', methods=['POST'])
    @deps.login_required
    def settings_unlock():
        user = deps.current_user()
        user.locked_until, user.failed_logins = None, 0
        db.session.commit()
        deps.log_activity(user.id, 'profile_update', 'unlock')
        flash('تم إلغاء قفل الدخول بكلمة المرور.', 'success')
        return redirect(url_for('settings'))

    @app.route('/settings/lock-now', methods=['POST'])
    @deps.login_required
    def settings_lock_now():
        # قفل فوري: يوقف الدخول بكلمة المرور ويطرد باقي الأجهزة (الـPasskey يبقى متاحاً)
        user = deps.current_user()
        user.locked_until = utc_now() + timedelta(minutes=user.lock_minutes or 15)
        db.session.commit()
        close_session(keep_current=True)
        ExtToken.query.filter_by(user_id=user.id).delete()
        db.session.commit()
        deps.log_activity(user.id, 'account_locked', 'manual')
        flash('تم قفل الدخول بكلمة المرور مؤقتاً وإنهاء كل الجلسات الأخرى.', 'success')
        return redirect(url_for('settings'))

    @app.route('/settings/delete-account', methods=['POST'])
    @deps.login_required
    def settings_delete_account():
        # حذف نهائي لا رجعة فيه: يتطلب كتابة اسم المستخدم (+ كلمة المرور إذا مفعّلة)
        user = deps.current_user()
        key = f'del{user.id}'
        typed = (request.form.get('confirm_username') or '').strip()
        if pw_limiter.is_blocked(key):
            flash('محاولات كثيرة. حاول بعد قليل.', 'error')
            return redirect(url_for('settings'))
        if typed != user.username:
            pw_limiter.record(key)
            flash('اسم المستخدم المكتوب غير مطابق. ما انحذف شي.', 'error')
            return redirect(url_for('settings'))
        if user.password_login_enabled and not deps.verify_master(request.form.get('current_password', ''), user.master_password_hash):
            pw_limiter.record(key)
            flash('كلمة المرور غير صحيحة. ما انحذف شي.', 'error')
            return redirect(url_for('settings'))
        uid = user.id
        close_session()
        for model in (Password, TotpItem, ZkEntry, ZkWrap, ZkVault, Credential, RecoveryCode, PhoneOtp,
                      ExtToken, UserSession, SharedSecret, QrLogin, ActivityLog):
            model.query.filter_by(user_id=uid).delete()
        db.session.delete(User.query.get(uid))
        db.session.commit()
        try:
            os.remove(avatar_path(uid))
        except OSError:
            pass
        session.clear()
        flash('تم حذف الحساب وكل بياناته نهائياً.', 'success')
        return redirect(url_for('home'))

    @app.route('/settings/password', methods=['POST'])
    @deps.login_required
    def settings_password():
        user = deps.current_user()
        key = f'pw{user.id}'
        current = request.form.get('current_password', '')
        new = request.form.get('new_password', '')
        confirm = request.form.get('confirm_password', '')
        if not user.password_login_enabled:
            flash('حسابك يدخل بـ Passkey فقط وبدون كلمة مرور رئيسية.', 'info')
        elif pw_limiter.is_blocked(key):
            flash('محاولات كثيرة. حاول بعد قليل.', 'error')
        elif not deps.verify_master(current, user.master_password_hash):
            pw_limiter.record(key)
            flash('كلمة المرور الحالية غير صحيحة.', 'error')
        elif len(new) < 8:
            flash('كلمة المرور الجديدة لازم تكون 8 أحرف على الأقل.', 'error')
        elif len(new.encode('utf-8')) > 72:
            flash('كلمة المرور الجديدة طويلة جداً (الحد الأقصى 72 بايت).', 'error')
        elif new != confirm:
            flash('كلمتا المرور الجديدتان غير متطابقتين.', 'error')
        elif deps.verify_master(new, user.master_password_hash):
            flash('كلمة المرور الجديدة نفس القديمة. اختر كلمة مختلفة.', 'error')
        else:
            user.master_password_hash = deps.hash_master(new)
            db.session.commit()
            pw_limiter.reset(key)
            close_session(keep_current=True)      # كل الأجهزة الثانية تُطرد
            ExtToken.query.filter_by(user_id=user.id).delete()   # وتُلغى توكنات الإضافة
            db.session.commit()
            deps.log_activity(user.id, 'password_change')
            flash('تم تغيير كلمة المرور الرئيسية.', 'success')
        return redirect(url_for('settings'))

    # ---------------- الأجهزة المسجّلة دخول
    @app.route('/sessions')
    @deps.login_required
    def sessions_page():
        user = deps.current_user()
        rows = (UserSession.query.filter_by(user_id=user.id)
                .order_by(UserSession.created_at.desc()).all())
        return render_template('sessions.html', rows=rows, current_sid=session.get('sid'))

    @app.route('/sessions/<int:session_id>/revoke', methods=['POST'])
    @deps.login_required
    def session_revoke(session_id):
        user = deps.current_user()
        row = db.session.get(UserSession, session_id)
        if row is None or row.user_id != user.id or row.sid == session.get('sid'):
            abort(404)
        db.session.delete(row)
        db.session.commit()
        deps.log_activity(user.id, 'session_revoke', row.device or '')
        flash('تم إنهاء جلسة الجهاز.', 'success')
        return redirect(url_for('sessions_page'))

    @app.route('/sessions/revoke-others', methods=['POST'])
    @deps.login_required
    def sessions_revoke_others():
        user = deps.current_user()
        close_session(keep_current=True)
        deps.log_activity(user.id, 'session_revoke', 'all')
        flash('تم إنهاء كل الجلسات الأخرى.', 'success')
        return redirect(url_for('sessions_page'))

    @app.route('/settings')
    @deps.login_required
    def settings():
        return render_template('settings.html', ext_tokens=ExtToken.query.filter_by(user_id=deps.current_user().id).all())

    @app.route('/settings/profile', methods=['POST'])
    @deps.login_required
    def settings_profile():
        user = deps.current_user()
        email, phone, problem = validate_contact(User, db, request.form.get('email'), request.form.get('phone'),
                                                 exclude_user_id=user.id)
        if problem:
            flash(problem, 'error')
            return redirect(url_for('settings'))
        if phone != user.phone:
            user.phone_verified = False
        user.email, user.phone = email, phone
        user.display_name = clean(request.form.get('display_name'), 80) or None
        user.full_name = clean(request.form.get('full_name'), 120) or None
        user.city = clean(request.form.get('city'), 80) or None
        user.bio = (request.form.get('bio') or '').strip()[:300] or None
        db.session.commit()
        deps.log_activity(user.id, 'profile_update')
        flash('تم حفظ معلومات الحساب.', 'success')
        return redirect(url_for('settings'))

    # توافق مع الرابط القديم
    @app.route('/profile', methods=['POST'])
    @deps.login_required
    def profile():
        return settings_profile()

    @app.route('/settings/avatar', methods=['POST'])
    @deps.login_required
    def settings_avatar():
        user = deps.current_user()
        f = request.files.get('avatar')
        raw = f.read(MAX_AVATAR_BYTES + 1) if f else b''
        if not raw:
            flash('اختر صورة أول.', 'error')
        elif len(raw) > MAX_AVATAR_BYTES:
            flash('الصورة كبيرة. الحد الأقصى 2 ميغابايت.', 'error')
        else:
            png = process_avatar(raw)
            if png is None:
                flash('الملف ليس صورة صالحة (PNG أو JPG أو WEBP أو GIF).', 'error')
            else:
                os.makedirs(AVATAR_DIR, exist_ok=True)
                with open(avatar_path(user.id), 'wb') as fh:
                    fh.write(png)
                user.avatar_v = (user.avatar_v or 0) + 1
                db.session.commit()
                deps.log_activity(user.id, 'avatar_update')
                flash('تم تغيير الصورة الشخصية.', 'success')
        return redirect(url_for('settings'))

    @app.route('/settings/avatar/delete', methods=['POST'])
    @deps.login_required
    def settings_avatar_delete():
        user = deps.current_user()
        try:
            os.remove(avatar_path(user.id))
        except FileNotFoundError:
            pass
        user.avatar_v = 0
        db.session.commit()
        flash('تم حذف الصورة الشخصية.', 'info')
        return redirect(url_for('settings'))

    @app.route('/avatar/<int:user_id>')
    @deps.login_required
    def avatar(user_id):
        user = deps.current_user()
        if user_id != user.id:      # كل حساب يشوف صورته فقط
            abort(404)
        if user.avatar_v and os.path.exists(avatar_path(user.id)):
            resp = send_file(avatar_path(user.id), mimetype='image/png', max_age=0)
        else:
            resp = make_response(initials_svg(user.display_name or user.username))
            resp.headers['Content-Type'] = 'image/svg+xml'
        resp.headers['Cache-Control'] = 'private, max-age=3600'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        return resp
