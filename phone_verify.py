"""توثيق رقم الهاتف برمز OTP عبر واتساب (اختياري، للعرض)."""
import hashlib
import hmac
import secrets
from datetime import timedelta

from flask import current_app, flash, redirect, request, url_for

import whatsapp
from contact import phone_taken_by_other
from database import PhoneOtp, User, db, utc_now
from security import RateLimiter

OTP_TTL = timedelta(minutes=5)
MAX_ATTEMPTS = 5


def init_phone_verify(app, deps):
    send_limiter = RateLimiter(max_attempts=3, window_seconds=3600)

    def digest(user_id, phone, code):
        key = current_app.secret_key.encode() if isinstance(current_app.secret_key, str) else current_app.secret_key
        return hmac.new(key, f'otp:{user_id}:{phone}:{code}'.encode(), hashlib.sha256).hexdigest()

    @app.route('/phone/send', methods=['POST'])
    @deps.login_required
    def phone_send():
        user = deps.current_user()
        if not user.phone:
            flash('أضف رقم هاتفك أول.', 'error')
        elif user.phone_verified:
            flash('رقمك موثّق من قبل.', 'info')
        elif phone_taken_by_other(User, db, user.phone, user.id):
            flash('تعذر توثيق هذا الرقم. قد يكون موثّقاً بحساب آخر.', 'error')
        elif send_limiter.is_blocked(f'u{user.id}'):
            flash('وصلت للحد الأقصى من الرسائل بالساعة. حاول لاحقاً.', 'error')
        else:
            send_limiter.record(f'u{user.id}')
            PhoneOtp.query.filter_by(user_id=user.id).delete()
            code = f'{secrets.randbelow(10**6):06d}'
            db.session.add(PhoneOtp(user_id=user.id, phone=user.phone, code_hash=digest(user.id, user.phone, code),
                                    expires_at=utc_now() + OTP_TTL))
            db.session.commit()
            status, detail = whatsapp.send_code(user.phone, code)
            if status == 'sent':
                flash('أرسلنا رمز التحقق على واتساب. صلاحيته 5 دقائق.', 'success')
            elif status == 'demo':
                flash('وضع العرض: الرمز ظهر بنافذة السيرفر (cmd) بدل واتساب.', 'info')
            else:
                PhoneOtp.query.filter_by(user_id=user.id).delete()
                db.session.commit()
                flash(f'تعذر إرسال الرمز: {detail}', 'error')
        return redirect(url_for('security'))

    @app.route('/phone/verify', methods=['POST'])
    @deps.login_required
    def phone_verify():
        user = deps.current_user()
        code = ''.join(ch for ch in request.form.get('code', '') if ch.isdigit())
        otp = PhoneOtp.query.filter_by(user_id=user.id).order_by(PhoneOtp.id.desc()).first()
        if not otp or otp.phone != user.phone or otp.expires_at < utc_now():
            flash('الرمز منتهي أو غير موجود. اطلب رمزاً جديداً.', 'error')
        elif otp.attempts >= MAX_ATTEMPTS:
            db.session.delete(otp)
            db.session.commit()
            flash('محاولات كثيرة خاطئة. اطلب رمزاً جديداً.', 'error')
        elif not hmac.compare_digest(otp.code_hash, digest(user.id, user.phone, code)):
            otp.attempts += 1
            db.session.commit()
            flash('الرمز غير صحيح.', 'error')
        elif phone_taken_by_other(User, db, user.phone, user.id):
            flash('تعذر توثيق هذا الرقم. قد يكون موثّقاً بحساب آخر.', 'error')
        else:
            user.phone_verified = True
            PhoneOtp.query.filter_by(user_id=user.id).delete()
            db.session.commit()
            deps.log_activity(user.id, 'phone_verified', user.phone)
            flash('تم توثيق رقم الهاتف.', 'success')
        return redirect(url_for('security'))
