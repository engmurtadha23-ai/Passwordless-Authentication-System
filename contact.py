"""التحقق من الإيميل ورقم الهاتف وتطبيعهما (بدون إرسال رسائل: الحساب يخزّن المعلومات فقط)."""
import re

EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}$')
PHONE_RE = re.compile(r'^\+[1-9][0-9]{7,14}$')


def normalize_email(raw):
    value = (raw or '').strip().lower()
    return value if len(value) <= 120 and EMAIL_RE.fullmatch(value) else None


def normalize_phone(raw):
    """يقبل 07701234567 (عراق) أو +9647701234567 أو 009647701234567."""
    value = re.sub(r'[\s\-().]', '', (raw or '').strip())
    if value.startswith('00'):
        value = '+' + value[2:]
    elif re.fullmatch(r'07[0-9]{9}', value):
        value = '+964' + value[1:]
    return value if PHONE_RE.fullmatch(value) else None


def validate_contact(User, db, email_raw, phone_raw, exclude_user_id=None):
    """يرجع (email, phone, خطأ). الخطأ None إذا كل شي سليم."""
    email = normalize_email(email_raw)
    if not email:
        return None, None, 'اكتب إيميلاً صحيحاً (مثل name@gmail.com).'
    phone = normalize_phone(phone_raw)
    if not phone:
        return None, None, 'رقم الهاتف غير صحيح. اكتبه مثل 07701234567 أو +9647701234567.'
    # لا نمنع تكرار الإيميل/الهاتف وقت التسجيل: ما نقدر نتأكد أنهما لصاحب الحساب، والمنع يسمح لأي أحد بحجزهما
    # (Squatting) ويكشف من هو مسجّل (Enumeration). الرقم يصير حصرياً فقط بعد توثيقه بالواتساب.
    return email, phone, None


def phone_taken_by_other(User, db, phone, user_id):
    """هل الرقم موثّق بحساب ثاني؟"""
    return User.query.filter(User.phone == phone, User.phone_verified.is_(True), User.id != user_id).first() is not None
