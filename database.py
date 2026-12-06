from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    master_password_hash = db.Column(db.String(200), nullable=False)
    # False = حساب بدون كلمة مرور (يدخل بـ Passkey أو رمز استرجاع فقط)
    has_password = db.Column(db.Boolean, default=True)
    email = db.Column(db.String(120))     # معلومات الحساب (بدون تحقق بالرسائل)
    phone = db.Column(db.String(20))
    phone_verified = db.Column(db.Boolean, default=False)
    display_name = db.Column(db.String(80))
    full_name = db.Column(db.String(120))
    city = db.Column(db.String(80))
    bio = db.Column(db.String(300))
    avatar_v = db.Column(db.Integer, default=0)   # 0 = بدون صورة، وإلا رقم نسخة الصورة
    failed_logins = db.Column(db.Integer, default=0)   # محاولات دخول فاشلة متتالية بكلمة المرور
    locked_until = db.Column(db.DateTime)               # قفل مؤقت للدخول بكلمة المرور
    lock_attempts = db.Column(db.Integer)               # عدد المحاولات قبل القفل (اختياري لكل حساب)
    lock_minutes = db.Column(db.Integer)                # مدة القفل بالدقائق (اختياري لكل حساب)
    biometric_login = db.Column(db.Boolean, default=True)   # تفعيل/إيقاف الدخول بالبصمة/الوجه (Passkey) دون حذفه
    created_at = db.Column(db.DateTime, default=utc_now)

    passwords = db.relationship('Password', backref='owner', lazy=True)
    activities = db.relationship('ActivityLog', backref='user', lazy=True)
    credentials = db.relationship('Credential', backref='owner', lazy=True, cascade='all, delete-orphan')
    recovery_codes = db.relationship('RecoveryCode', backref='user', lazy=True, cascade='all, delete-orphan')

    @property
    def biometric_enabled(self):
        return self.biometric_login is not False

    @property
    def password_login_enabled(self):
        return self.has_password is not False


class Password(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    site_name = db.Column(db.String(120), nullable=False)
    site_username = db.Column(db.String(120), nullable=False)
    site_url = db.Column(db.String(255))   # اختياري: نطاق الموقع لتعبئة الإضافة (مثل github.com)
    encrypted_password = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(50), default='عام')
    created_at = db.Column(db.DateTime, default=utc_now)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)


class ActivityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    action = db.Column(db.String(50), nullable=False)
    details = db.Column(db.String(255), default='')
    device = db.Column(db.String(80))   # مثال: Chrome · Windows
    created_at = db.Column(db.DateTime, default=utc_now)


class Credential(db.Model):
    """مفتاح Passkey (WebAuthn): نخزّن المفتاح العام فقط، والمفتاح الخاص يبقى بجهاز المستخدم."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    credential_id = db.Column(db.Text, unique=True, nullable=False)   # base64url
    public_key = db.Column(db.Text, nullable=False)                   # base64url (COSE)
    sign_count = db.Column(db.Integer, default=0)
    name = db.Column(db.String(80), default='Passkey')
    transports = db.Column(db.String(100), default='')
    created_at = db.Column(db.DateTime, default=utc_now)
    last_used_at = db.Column(db.DateTime)


class RecoveryCode(db.Model):
    """رمز استرجاع يُستخدم مرة واحدة. نخزّن HMAC فقط وليس الرمز نفسه."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    code_hash = db.Column(db.String(64), nullable=False)
    used_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=utc_now)


class TotpItem(db.Model):
    """سر TOTP (مثل Google Authenticator) مشفّر بنفس مفتاح الخزنة."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    issuer = db.Column(db.String(120), nullable=False)
    account = db.Column(db.String(120), default='')
    encrypted_secret = db.Column(db.Text, nullable=False)
    digits = db.Column(db.Integer, default=6)
    period = db.Column(db.Integer, default=30)
    created_at = db.Column(db.DateTime, default=utc_now)


class ZkVault(db.Model):
    """خزنة صفر-معرفة: السيرفر يخزّن نصوصاً مشفّرة فقط ولا يملك أي مفتاح لفكها."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), unique=True, nullable=False)
    prf_salt = db.Column(db.String(64), nullable=False)      # ملح PRF (عام، ليس سراً)
    created_at = db.Column(db.DateTime, default=utc_now)


class ZkWrap(db.Model):
    """مفتاح الخزنة (DEK) مغلَّف بمفتاح مشتق من Passkey (PRF) أو بمفتاح استرجاع."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    kind = db.Column(db.String(10), nullable=False)          # passkey | recovery
    credential_id = db.Column(db.Text)                       # base64url (للـ passkey فقط)
    wrapped = db.Column(db.Text, nullable=False)             # base64(iv + ciphertext)
    created_at = db.Column(db.DateTime, default=utc_now)


class ZkEntry(db.Model):
    """سجل مشفّر بالكامل داخل المتصفح (اسم الموقع واسم المستخدم وكلمة المرور كلها داخل ct)."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    ct = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)


class PhoneOtp(db.Model):
    """رمز تحقق من رقم الهاتف (واتساب). نخزّن HMAC فقط، وينتهي بسرعة."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    phone = db.Column(db.String(20), nullable=False)
    code_hash = db.Column(db.String(64), nullable=False)
    attempts = db.Column(db.Integer, default=0)
    expires_at = db.Column(db.DateTime, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)


class UserSession(db.Model):
    """جلسة دخول مفتوحة بالسيرفر. الخروج أو تغيير كلمة المرور يحذفها فيبطل أي كوكي قديم."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    sid = db.Column(db.String(64), unique=True, nullable=False, index=True)
    device = db.Column(db.String(120))
    created_at = db.Column(db.DateTime, default=utc_now)


def open_session(user_id, device=None):
    """يفتح جلسة جديدة بالسيرفر ويضع معرّفها بكوكي المتصفح."""
    import secrets
    from datetime import timedelta
    from flask import session as browser_session
    UserSession.query.filter(UserSession.created_at < utc_now() - timedelta(days=1)).delete()
    sid = secrets.token_urlsafe(32)
    db.session.add(UserSession(user_id=user_id, sid=sid, device=(device or '')[:120]))
    db.session.commit()
    browser_session['sid'] = sid


def close_session(keep_current=False):
    """يحذف جلسة المتصفح الحالية، أو (keep_current) كل جلسات المستخدم الثانية."""
    from flask import session as browser_session
    sid = browser_session.get('sid')
    user_id = browser_session.get('user_id')
    if keep_current and user_id:
        UserSession.query.filter(UserSession.user_id == user_id, UserSession.sid != sid).delete()
    elif sid:
        UserSession.query.filter_by(sid=sid).delete()
    db.session.commit()


class QrLogin(db.Model):
    """طلب دخول بـ QR: الكمبيوتر يطلب، والموبايل (المسجّل دخوله) يوافق. نخزّن بصمات الأسرار فقط."""
    id = db.Column(db.Integer, primary_key=True)
    poll_hash = db.Column(db.String(64), unique=True, nullable=False)      # سر الكمبيوتر (لا يظهر في الـ QR)
    approve_hash = db.Column(db.String(64), unique=True, nullable=False)   # رمز الـ QR (للموافقة فقط)
    code = db.Column(db.String(2), nullable=False)                         # رقم التأكيد المعروض على الكمبيوتر
    status = db.Column(db.String(10), default='pending', nullable=False)   # pending/approved/used/denied
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), index=True)
    device = db.Column(db.String(120), default='')
    ip = db.Column(db.String(64), default='')
    attempts = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=utc_now)
    expires_at = db.Column(db.DateTime, nullable=False)


class SharedSecret(db.Model):
    """رابط مشاركة كلمة مرور لمرة واحدة. نخزّن بصمة الرابط فقط، وكلمة المرور تبقى مشفّرة حتى تُعرض."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    site_name = db.Column(db.String(120), nullable=False)
    site_username = db.Column(db.String(120), default='')
    encrypted_password = db.Column(db.Text, default='')   # يُمسح فور العرض الأول
    expires_at = db.Column(db.DateTime, nullable=False)
    viewed_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=utc_now)


class ExtToken(db.Model):
    """توكن ربط إضافة المتصفح: نخزّن بصمته فقط (SHA-256)."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    name = db.Column(db.String(80), default='Chrome')
    created_at = db.Column(db.DateTime, default=utc_now)
    last_used_at = db.Column(db.DateTime)
    user = db.relationship('User')
