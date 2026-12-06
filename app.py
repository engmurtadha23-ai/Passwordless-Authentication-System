import functools
import os
import time
import re
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from sqlalchemy import inspect, text
from types import SimpleNamespace

from breach import check_password_breach
from config import DATABASE_PATH, FLASK_SECRET_PATH
from werkzeug.middleware.proxy_fix import ProxyFix
from database import ActivityLog, Password, TotpItem, User, UserSession, close_session, db, open_session, utc_now
from encryption import encrypt_password, safe_decrypt
from contact import validate_contact
from health import analyze
from passkeys import init_passkeys
from security import RateLimiter
from vault_tools import init_vault_tools
from phone_verify import init_phone_verify
from zk import init_zk
from account import init_account
from extension_api import init_extension
from extras import init_extras
from qr_login import init_qr_login
from i18n import init_i18n

APP_NAME = 'Passwordless Authentication System'
SESSION_MINUTES = 5
CATEGORIES = ['عام', 'تواصل اجتماعي', 'بريد إلكتروني', 'بنوك ومال', 'عمل', 'دراسة', 'تسوق', 'ألعاب وترفيه']
IRAQ_TZ = timezone(timedelta(hours=3))  # العراق: UTC+3 بدون توقيت صيفي

ACTION_LABELS = {
    'password_change': ('تغيير كلمة المرور الرئيسية', 'good'),
    'profile_update': ('تعديل معلومات الحساب', 'good'),
    'avatar_update': ('تغيير الصورة الشخصية', 'good'),
    'signup': ('إنشاء حساب', 'good'),
    'login': ('تسجيل دخول', 'good'),
    'login_failed': ('محاولة دخول فاشلة', 'bad'),
    'account_locked': ('قُفل الدخول بكلمة المرور مؤقتاً بعد محاولات فاشلة كثيرة', 'bad'),
    'session_revoke': ('إنهاء جلسة جهاز', 'neutral'),
    'ext_pair': ('ربط إضافة المتصفح', 'good'),
    'ext_revoke': ('إلغاء ربط إضافة المتصفح', 'neutral'),
    'ext_fill': ('تعبئة تلقائية من الإضافة', 'neutral'),
    'logout': ('تسجيل خروج', 'neutral'),
    'add': ('إضافة كلمة مرور', 'good'),
    'edit': ('تعديل كلمة مرور', 'neutral'),
    'delete': ('حذف كلمة مرور', 'bad'),
    'reveal': ('عرض/نسخ كلمة مرور', 'neutral'),
    'breach_check': ('فحص تسريب', 'neutral'),
    'signup_passkey': ('إنشاء حساب بـ Passkey', 'good'),
    'login_passkey': ('دخول بـ Passkey', 'good'),
    'passkey_add': ('إضافة Passkey', 'good'),
    'passkey_remove': ('حذف Passkey', 'bad'),
    'recovery_login': ('دخول برمز استرجاع', 'neutral'),
    'recovery_regen': ('توليد رموز استرجاع جديدة', 'neutral'),
    'new_device': ('دخول من جهاز جديد', 'bad'),
    'totp_add': ('إضافة رمز TOTP', 'good'),
    'totp_delete': ('حذف رمز TOTP', 'bad'),
    'biometric_on': ('تفعيل الدخول بالبصمة/الوجه', 'good'),
    'biometric_off': ('إيقاف الدخول بالبصمة/الوجه', 'warn'),
    'login_qr': ('دخول بـ QR من جهاز آخر', 'good'),
    'qr_approve': ('وافقت على دخول جهاز بـ QR', 'neutral'),
    'qr_deny': ('رفضت دخول جهاز بـ QR', 'neutral'),
    'share_create': ('إنشاء رابط مشاركة كلمة مرور', 'neutral'),
    'share_view': ('فتح رابط مشاركة (استُهلك)', 'good'),
    'share_revoke': ('إلغاء رابط مشاركة', 'neutral'),
    'activity_export': ('تصدير سجل النشاط', 'neutral'),
    'backup_export': ('تصدير نسخة احتياطية', 'neutral'),
    'backup_import': ('استيراد نسخة احتياطية', 'neutral'),
    'zk_enable': ('تفعيل الخزنة الآمنة', 'good'),
    'zk_destroy': ('حذف الخزنة الآمنة', 'bad'),
    'zk_recovery': ('تجديد مفتاح استرجاع الخزنة الآمنة', 'neutral'),
    'phone_verified': ('توثيق رقم الهاتف', 'good'),
}
LOGIN_ACTIONS = ('signup', 'signup_passkey', 'login', 'login_passkey', 'recovery_login')


def load_secret_key():
    if os.path.exists(FLASK_SECRET_PATH):
        with open(FLASK_SECRET_PATH, 'r') as f:
            value = f.read().strip()
            if value:
                return value
    value = secrets.token_hex(32)
    with open(FLASK_SECRET_PATH, 'w') as f:
        f.write(value)
    try:
        os.chmod(FLASK_SECRET_PATH, 0o600)
    except OSError:
        pass
    return value


app = Flask(__name__)
if os.environ.get('PM_BEHIND_PROXY') == '1':     # خلف وسيط موثوق (PythonAnywhere): نقرأ العنوان الحقيقي من X-Forwarded-For
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
app.config.update(
    SECRET_KEY=load_secret_key(),
    SQLALCHEMY_DATABASE_URI='sqlite:///' + DATABASE_PATH.replace('\\', '/'),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=SESSION_MINUTES),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('PM_ORIGIN', '').startswith('https://'),
    MAX_CONTENT_LENGTH=64 * 1024,
)
db.init_app(app)

login_limiter = RateLimiter(max_attempts=5, window_seconds=300)          # لكل (عنوان + اسم مستخدم)
ip_limiter = RateLimiter(max_attempts=30, window_seconds=300)             # لكل عنوان (تخمين على أسماء كثيرة)
LOCK_AFTER = 10          # محاولات فاشلة متتالية على نفس الحساب (من أي عناوين)
LOCK_MINUTES = 15
signup_limiter = RateLimiter(max_attempts=10, window_seconds=3600)
breach_limiter = RateLimiter(max_attempts=30, window_seconds=60)

# هاش وهمي لتساوي زمن الرد سواء المستخدم موجود أو لا
_DUMMY_HASH = bcrypt.hashpw(b'dummy-password', bcrypt.gensalt()).decode()


# ---------------------------------------------------------------- قاعدة البيانات

def ensure_schema():
    """ينشئ الجداول، ويضيف أي أعمدة ناقصة بقاعدة بيانات قديمة (ترقية آمنة بدون فقد بيانات)."""
    db.create_all()
    inspector = inspect(db.engine)
    for table in db.metadata.sorted_tables:
        existing = {c['name'] for c in inspector.get_columns(table.name)}
        for column in table.columns:
            if column.name in existing:
                continue
            ddl = column.type.compile(db.engine.dialect)
            default = ''
            if column.name == 'category':
                default = " DEFAULT 'عام'"
            elif column.name == 'details':
                default = " DEFAULT ''"
            elif column.name in ('has_password', 'biometric_login'):
                default = ' DEFAULT 1'
            elif column.name in ('phone_verified', 'avatar_v', 'failed_logins'):
                default = ' DEFAULT 0'
            with db.engine.begin() as conn:
                conn.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN {column.name} {ddl}{default}'))


with app.app_context():
    ensure_schema()


# ---------------------------------------------------------------- أدوات مساعدة

def client_ip():
    return request.remote_addr or 'unknown'


def device_label(user_agent=None):
    """وصف مختصر للجهاز من User-Agent، مثل: Chrome · Windows."""
    ua = user_agent if user_agent is not None else request.headers.get('User-Agent', '')
    browser = 'متصفح غير معروف'
    for needle, name in (('Edg/', 'Edge'), ('OPR/', 'Opera'), ('Firefox/', 'Firefox'),
                         ('Chrome/', 'Chrome'), ('Safari/', 'Safari')):
        if needle in ua:
            browser = name
            break
    system = 'نظام غير معروف'
    for needle, name in (('Windows', 'Windows'), ('Android', 'Android'), ('iPhone', 'iPhone'),
                         ('iPad', 'iPad'), ('Mac OS', 'Mac'), ('Linux', 'Linux')):
        if needle in ua:
            system = name
            break
    return f'{browser} · {system}'


def log_activity(user_id, action, details=''):
    device = device_label()
    if action in LOGIN_ACTIONS:
        known = ActivityLog.query.filter(ActivityLog.user_id == user_id, ActivityLog.device.isnot(None),
                                         ActivityLog.action.in_(LOGIN_ACTIONS))
        if known.count() and not known.filter(ActivityLog.device == device).count():
            db.session.add(ActivityLog(user_id=user_id, action='new_device', details=device, device=device))
    db.session.add(ActivityLog(user_id=user_id, action=action, details=details[:255], device=device))
    db.session.commit()


def current_user():
    if 'user' not in g:
        user_id, sid = session.get('user_id'), session.get('sid')
        g.user = None
        # الجلسة لازم تكون مفتوحة بالسيرفر (تُحذف عند الخروج) وإلا الكوكي القديم ما يفيد
        if user_id and sid and UserSession.query.filter_by(sid=sid, user_id=user_id).first():
            g.user = db.session.get(User, user_id)
    return g.user


def login_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            session.clear()
            if request.method != 'GET' and request.headers.get('X-CSRFToken'):
                return jsonify(error='انتهت الجلسة، سجّل الدخول من جديد.'), 401
            flash('الرجاء تسجيل الدخول أولاً.', 'info')
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapper


def csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_urlsafe(32)
    return session['csrf_token']


def hash_master(password):
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')


def verify_master(password, stored_hash):
    try:
        return bcrypt.checkpw(password.encode('utf-8'), stored_hash.encode('utf-8'))
    except ValueError:
        return False


def get_own_entry(entry_id):
    entry = db.session.get(Password, entry_id)
    if entry is None or entry.user_id != current_user().id:
        abort(404)
    return entry


@app.template_filter('iraq_time')
def iraq_time(value):
    if value is None:
        return ''
    return value.replace(tzinfo=timezone.utc).astimezone(IRAQ_TZ).strftime('%Y-%m-%d  %I:%M %p')


def has_vault_data():
    """هل عند المستخدم شي يستحق النسخ الاحتياطي؟ (يُستدعى من القالب عند الحاجة فقط)"""
    user = current_user()
    if not user:
        return False
    return bool(Password.query.filter_by(user_id=user.id).first() or TotpItem.query.filter_by(user_id=user.id).first())


@app.context_processor
def inject_globals():
    elapsed = 0
    if 'user_id' in session:
        elapsed = max(0, int(time.time()) - session.setdefault('login_at', int(time.time())))
    return dict(csrf_token=csrf_token, app_name=APP_NAME, user=current_user(), has_vault_data=has_vault_data,
                session_minutes=SESSION_MINUTES, session_elapsed=elapsed, now_utc=utc_now())


@app.before_request
def use_localhost():
    # الـ Passkeys تحتاج اسم نطاق (localhost) وليس عنوان IP، فنحوّل 127.0.0.1 تلقائياً
    if request.method == 'GET' and request.host.split(':')[0] == '127.0.0.1':
        return redirect(request.url.replace('127.0.0.1', 'localhost', 1), code=302)


@app.before_request
def protect():
    session.permanent = True
    if request.method == 'POST':
        sent = request.form.get('csrf_token') or request.headers.get('X-CSRFToken') or ''
        expected = session.get('csrf_token', '')
        if not expected or not secrets.compare_digest(sent, expected):
            session.pop('user_id', None)
            if request.headers.get('X-CSRFToken') or request.is_json:
                return jsonify(ok=False, error='انتهت الجلسة، حدّث الصفحة وحاول من جديد.'), 400
            flash('انتهت صلاحية الصفحة. حاول مرة ثانية.', 'error')
            return redirect(url_for('login'))


@app.after_request
def secure_headers(response):
    if os.environ.get('PM_ORIGIN', '').startswith('https://'):
        response.headers['Strict-Transport-Security'] = 'max-age=31536000'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
    )
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    if not request.path.startswith('/static'):
        response.headers['Cache-Control'] = 'no-store'
    return response


# ---------------------------------------------------------------- الصفحات العامة

@app.route('/')
def home():
    if current_user():
        return redirect(url_for('dashboard'))
    return render_template('home.html')


@app.route('/manifest.webmanifest')
def manifest():
    data = {
        'name': 'Passwordless Authentication System',
        'short_name': 'Passwordless',
        'description': 'نظام مصادقة بدون كلمة مرور (Passkeys) مع خزنة مشفّرة',
        'lang': 'ar', 'dir': 'rtl',
        'start_url': '/splash', 'scope': '/',
        'display': 'standalone', 'orientation': 'any',
        'background_color': '#0a1121', 'theme_color': '#0b2a6f',
        'icons': [
            {'src': '/static/img/icon-192.png', 'sizes': '192x192', 'type': 'image/png', 'purpose': 'any'},
            {'src': '/static/img/icon-512.png', 'sizes': '512x512', 'type': 'image/png', 'purpose': 'any'},
            {'src': '/static/img/icon-maskable-512.png', 'sizes': '512x512', 'type': 'image/png', 'purpose': 'maskable'},
        ],
    }
    response = jsonify(data)
    response.mimetype = 'application/manifest+json'
    return response


@app.route('/sw.js')
def service_worker():
    # Service Worker بسيط يمرّر الطلبات للشبكة فقط (بدون كاش) ليصبح الموقع قابلاً للتثبيت كتطبيق
    js = ("self.addEventListener('install',function(){self.skipWaiting();});"
          "self.addEventListener('activate',function(e){e.waitUntil(self.clients.claim());});"
          "self.addEventListener('fetch',function(e){e.respondWith(fetch(e.request));});")
    response = app.response_class(js)
    response.mimetype = 'application/javascript'
    response.headers['Cache-Control'] = 'no-cache'
    response.headers['Service-Worker-Allowed'] = '/'
    return response


@app.route('/splash')
def splash():
    return render_template('splash.html')


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if current_user():
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        if signup_limiter.is_blocked(client_ip()):
            flash('محاولات كثيرة لإنشاء حسابات. حاول لاحقاً.', 'error')
            return render_template('signup.html'), 429

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')

        error = None
        if not re.fullmatch(r'[A-Za-z0-9_.\-]{3,40}', username):
            error = 'اسم المستخدم 3-40 حرف: أحرف إنكليزية وأرقام و _ . - فقط.'
        elif len(password) < 8:
            error = 'كلمة المرور الرئيسية لازم تكون 8 أحرف على الأقل.'
        elif len(password.encode('utf-8')) > 72:
            error = 'كلمة المرور الرئيسية طويلة جداً (الحد الأقصى 72 بايت).'
        elif password != confirm:
            error = 'كلمتا المرور غير متطابقتين.'
        elif User.query.filter(db.func.lower(User.username) == username.lower()).first():
            error = 'اسم المستخدم مستخدم من قبل.'
        email, phone, problem = validate_contact(User, db, request.form.get('email'), request.form.get('phone'))
        if not error:
            error = problem

        if error:
            signup_limiter.record(client_ip())
            flash(error, 'error')
            return render_template('signup.html', username=username, email=request.form.get('email', ''),
                                   phone=request.form.get('phone', '')), 400

        new_user = User(username=username, master_password_hash=hash_master(password), has_password=True,
                        email=email, phone=phone)
        db.session.add(new_user)
        db.session.commit()
        log_activity(new_user.id, 'signup')
        flash('تم إنشاء الحساب بنجاح. سجّل الدخول الآن.', 'success')
        return redirect(url_for('login'))

    return render_template('signup.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user():
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        key = f'{client_ip()}|{username.lower()}'
        ip_key = f'ip|{client_ip()}'

        if login_limiter.is_blocked(key) or ip_limiter.is_blocked(ip_key):
            wait = max(login_limiter.retry_after(key), ip_limiter.retry_after(ip_key))
            flash(f'محاولات كثيرة خاطئة. انتظر {wait} ثانية وحاول مرة ثانية.', 'error')
            return render_template('login.html', username=username), 429

        found = User.query.filter(db.func.lower(User.username) == username.lower()).first()
        ok = verify_master(password, found.master_password_hash if found else _DUMMY_HASH)
        locked = bool(found and found.locked_until and found.locked_until > utc_now())

        if found and ok and found.password_login_enabled and not locked:
            login_limiter.reset(key)
            found.failed_logins, found.locked_until = 0, None
            db.session.commit()
            session.clear()
            session.permanent = True
            session['user_id'] = found.id
            open_session(found.id, device_label())
            session['login_at'] = int(time.time())
            log_activity(found.id, 'login')
            return redirect(url_for('dashboard'))

        login_limiter.record(key)
        ip_limiter.record(ip_key)
        if found:
            log_activity(found.id, 'login_failed', f'IP: {client_ip()}')
            if not locked:
                found.failed_logins = (found.failed_logins or 0) + 1
                if found.failed_logins >= (found.lock_attempts or LOCK_AFTER):
                    found.locked_until = utc_now() + timedelta(minutes=found.lock_minutes or LOCK_MINUTES)
                    found.failed_logins = 0
                    db.session.commit()
                    log_activity(found.id, 'account_locked', f'IP: {client_ip()}')
                db.session.commit()
        # رسالة واحدة لكل الحالات (خطأ، حساب غير موجود، حساب مقفل) حتى لا نكشف وجود الحساب
        flash('اسم المستخدم أو كلمة المرور غير صحيحة. إذا تكررت المحاولات يُقفل الدخول بكلمة المرور مؤقتاً '
              f'({LOCK_MINUTES} دقيقة)، وتقدر تدخل بـ Passkey.', 'error')
        return render_template('login.html', username=username), 401

    return render_template('login.html')


@app.route('/logout', methods=['POST'])
def logout():
    user = current_user()
    if user:
        log_activity(user.id, 'logout')
    close_session()
    session.clear()
    flash('تم تسجيل الخروج.', 'info')
    return redirect(url_for('login'))


# ---------------------------------------------------------------- الخزنة

@app.route('/vault')
@login_required
def vault():
    entries = (Password.query.filter_by(user_id=current_user().id)
               .order_by(Password.site_name.asc()).all())
    alert = (ActivityLog.query.filter_by(user_id=current_user().id, action='new_device')
             .order_by(ActivityLog.id.desc()).first())
    latest_login = (ActivityLog.query.filter(ActivityLog.user_id == current_user().id,
                                             ActivityLog.action.in_(LOGIN_ACTIONS))
                    .order_by(ActivityLog.id.desc()).first())
    # التنبيه يخص آخر دخول فقط (الدخول اللي سجّله مباشرة بعد التنبيه)
    if (alert and latest_login and latest_login.id > alert.id
            and not ActivityLog.query.filter(ActivityLog.user_id == alert.user_id,
                                             ActivityLog.action.in_(LOGIN_ACTIONS),
                                             ActivityLog.id > alert.id, ActivityLog.id < latest_login.id).count()
            and session.get('alert_seen') != alert.id
            and datetime.now(timezone.utc).replace(tzinfo=None) - alert.created_at < timedelta(minutes=10)):
        session['alert_seen'] = alert.id
        flash(f'تنبيه: تم الدخول لحسابك الآن من جهاز جديد ({alert.details}). '
              'إذا مو انت، احذف الـ Passkey المشبوه من صفحة الأمان.', 'error')
    return render_template('vault.html', entries=entries, categories=CATEGORIES)


@app.route('/health')
@login_required
def health():
    entries = Password.query.filter_by(user_id=current_user().id).all()
    report = analyze(entries, safe_decrypt, datetime.now(timezone.utc).replace(tzinfo=None))
    return render_template('health.html', report=report)


def read_entry_form():
    data = {
        'site_name': request.form.get('site_name', '').strip(),
        'site_username': request.form.get('site_username', '').strip(),
        'password': request.form.get('password', ''),
        'category': request.form.get('category', 'عام'),
        'site_url': request.form.get('site_url', '').strip(),
    }
    if data['category'] not in CATEGORIES:
        data['category'] = 'عام'
    return data


def validate_entry(data, password_required):
    if not data['site_name'] or len(data['site_name']) > 120:
        return 'اسم الموقع مطلوب (حتى 120 حرف).'
    if not data['site_username'] or len(data['site_username']) > 120:
        return 'اسم المستخدم أو البريد مطلوب (حتى 120 حرف).'
    if len(data['site_url']) > 255:
        return 'رابط الموقع طويل جداً.'
    if password_required and not data['password']:
        return 'كلمة المرور مطلوبة.'
    if len(data['password']) > 500:
        return 'كلمة المرور طويلة جداً.'
    return None


@app.route('/add-password', methods=['GET', 'POST'])
@login_required
def add_password():
    if request.method == 'POST':
        data = read_entry_form()
        error = validate_entry(data, password_required=True)
        if error:
            flash(error, 'error')
            return render_template('entry_form.html', mode='add', entry=data, categories=CATEGORIES), 400

        entry = Password(user_id=current_user().id, site_name=data['site_name'],
                         site_username=data['site_username'], category=data['category'],
                         site_url=data['site_url'] or None,
                         encrypted_password=encrypt_password(data['password']))
        db.session.add(entry)
        db.session.commit()
        log_activity(current_user().id, 'add', data['site_name'])
        flash('تمت إضافة كلمة المرور وتشفيرها.', 'success')
        return redirect(url_for('vault'))

    return render_template('entry_form.html', mode='add', entry={'category': 'عام'}, categories=CATEGORIES)


@app.route('/edit-password/<int:entry_id>', methods=['GET', 'POST'])
@login_required
def edit_password(entry_id):
    entry = get_own_entry(entry_id)

    if request.method == 'POST':
        data = read_entry_form()
        error = validate_entry(data, password_required=False)
        if error:
            flash(error, 'error')
            return render_template('entry_form.html', mode='edit', entry=data, entry_id=entry.id,
                                   categories=CATEGORIES), 400

        entry.site_name = data['site_name']
        entry.site_username = data['site_username']
        entry.category = data['category']
        entry.site_url = data['site_url'] or None
        if data['password']:  # فارغة = أبقِ كلمة المرور الحالية
            entry.encrypted_password = encrypt_password(data['password'])
        db.session.commit()
        log_activity(current_user().id, 'edit', entry.site_name)
        flash('تم حفظ التعديلات.', 'success')
        return redirect(url_for('vault'))

    return render_template('entry_form.html', mode='edit', entry=entry, entry_id=entry.id, categories=CATEGORIES)


@app.route('/delete-password/<int:entry_id>', methods=['POST'])
@login_required
def delete_password(entry_id):
    entry = get_own_entry(entry_id)
    name = entry.site_name
    db.session.delete(entry)
    db.session.commit()
    log_activity(current_user().id, 'delete', name)
    flash('تم حذف كلمة المرور.', 'success')
    return redirect(url_for('vault'))


@app.route('/reveal/<int:entry_id>', methods=['POST'])
@login_required
def reveal(entry_id):
    entry = get_own_entry(entry_id)
    plain = safe_decrypt(entry.encrypted_password)
    if plain is None:
        return jsonify(error='تعذر فك التشفير (مفتاح secret.key غير مطابق).'), 500
    log_activity(current_user().id, 'reveal', entry.site_name)
    return jsonify(password=plain)


@app.route('/check-breach/<int:entry_id>', methods=['POST'])
@login_required
def check_breach(entry_id):
    entry = get_own_entry(entry_id)
    key = f'u{current_user().id}'
    if breach_limiter.is_blocked(key):
        return jsonify(status='error', message='طلبات كثيرة، انتظر دقيقة.'), 429
    breach_limiter.record(key)

    plain = safe_decrypt(entry.encrypted_password)
    if plain is None:
        return jsonify(status='error', message='تعذر فك التشفير.'), 500

    count = check_password_breach(plain)
    if count is None:
        return jsonify(status='error', message='تعذر الاتصال بخدمة الفحص. تأكد من الإنترنت.')
    log_activity(current_user().id, 'breach_check', f'{entry.site_name}: {"مسربة" if count else "سليمة"}')
    return jsonify(status='leaked' if count else 'safe', count=count)


@app.route('/activity')
@login_required
def activity():
    logs = (ActivityLog.query.filter_by(user_id=current_user().id)
            .order_by(ActivityLog.created_at.desc(), ActivityLog.id.desc()).limit(200).all())
    return render_template('activity.html', logs=logs, labels=ACTION_LABELS)


# ---------------------------------------------------------------- أخطاء

@app.errorhandler(404)
def not_found(_):
    return render_template('error.html', code=404, message='الصفحة غير موجودة.'), 404


@app.errorhandler(413)
def too_large(_):
    return render_template('error.html', code=413, message='الطلب كبير جداً.'), 413


@app.errorhandler(500)
def server_error(_):
    return render_template('error.html', code=500, message='حدث خطأ غير متوقع.'), 500


passkey_tools = init_passkeys(app, SimpleNamespace(
    login_required=login_required, current_user=current_user, log_activity=log_activity,
    hash_master=hash_master, client_ip=client_ip, signup_limiter=signup_limiter, device_label=device_label))

init_vault_tools(app, SimpleNamespace(
    login_required=login_required, current_user=current_user, log_activity=log_activity))

init_phone_verify(app, SimpleNamespace(
    login_required=login_required, current_user=current_user, log_activity=log_activity))
init_i18n(app)
init_account(app, SimpleNamespace(
    login_required=login_required, current_user=current_user, log_activity=log_activity,
    hash_master=hash_master, verify_master=verify_master, safe_decrypt=safe_decrypt))
init_qr_login(app, SimpleNamespace(
    login_required=login_required, current_user=current_user, log_activity=log_activity,
    verify_master=verify_master, client_ip=client_ip, device_label=device_label))
init_extras(app, SimpleNamespace(
    login_required=login_required, current_user=current_user, log_activity=log_activity,
    safe_decrypt=safe_decrypt, action_labels=ACTION_LABELS))
init_extension(app, SimpleNamespace(
    login_required=login_required, current_user=current_user, log_activity=log_activity,
    safe_decrypt=safe_decrypt, device_label=device_label))
init_zk(app, SimpleNamespace(
    login_required=login_required, current_user=current_user, log_activity=log_activity,
    breach_limiter=breach_limiter))


if __name__ == '__main__':
    print('\n  افتح المتصفح على:  http://localhost:5000\n')
    app.run(host='127.0.0.1', port=5000, debug=os.environ.get('PM_DEBUG') == '1')
