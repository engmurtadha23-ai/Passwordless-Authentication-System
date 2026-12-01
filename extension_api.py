"""واجهة إضافة Chrome: ربط الإضافة بحسابك عبر توكن خاص، ثم التعبئة التلقائية بنقرة منك.

مبادئ الأمان:
- التوكن يظهر مرة واحدة فقط، ونخزّن بصمته (SHA-256) وليس التوكن نفسه.
- الواجهة تقبل ترويسة Authorization فقط (لا كوكي)، فلا يمكن استغلالها بهجوم CSRF.
- كلمة المرور تُسلَّم فقط للموقع المطابق للسجل (نطاق site_url أو اسم الموقع)، وعبر HTTPS (أو localhost).
- التوكن يُحذف عند تغيير كلمة المرور أو «قفل الحساب الآن»، ويُسجَّل كل استخدام بسجل النشاط.
"""
import hashlib
import secrets
from urllib.parse import urlparse

from flask import abort, flash, jsonify, redirect, render_template, request, url_for

from database import ExtToken, Password, db, utc_now
from security import RateLimiter

PREFIX = 'pmx_'
SECOND_LEVEL = {'co', 'com', 'org', 'net', 'gov', 'edu', 'ac'}
LOCAL_HOSTS = {'localhost', '127.0.0.1'}


def token_hash(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def normalize_host(value):
    """يستخرج اسم النطاق من رابط أو نطاق: أحرف صغيرة، بدون www ولا منفذ."""
    value = (value or '').strip().lower()
    if not value:
        return ''
    parsed = urlparse(value if '://' in value else '//' + value)
    host = (parsed.hostname or '').strip('.')
    return host[4:] if host.startswith('www.') else host


def host_matches(entry, host):
    """هل هذا السجل يخص هذا النطاق؟ (مطابقة صارمة: لا تُقبل نطاقات فرعية مزيفة مثل github.evil.com)"""
    host = normalize_host(host)
    if not host:
        return False
    if entry.site_url:
        wanted = normalize_host(entry.site_url)
        return bool(wanted) and (host == wanted or host.endswith('.' + wanted))
    label = ''.join((entry.site_name or '').lower().split())
    if len(label) < 3:
        return False
    if '.' in label:                                   # اسم الموقع مكتوب كنطاق: github.com
        domain = normalize_host(label)
        return bool(domain) and (host == domain or host.endswith('.' + domain))
    parts = host.split('.')
    main = parts[-2] if len(parts) >= 2 else parts[0]
    if len(parts) >= 3 and main in SECOND_LEVEL:
        main = parts[-3]
    return label == main


def origin_ok(origin):
    """التعبئة فقط على HTTPS، أو localhost للتجربة."""
    parsed = urlparse(origin or '')
    if parsed.scheme == 'https':
        return True
    return parsed.scheme == 'http' and (parsed.hostname or '') in LOCAL_HOSTS


def init_extension(app, deps):
    auth_limiter = RateLimiter(max_attempts=20, window_seconds=300)

    def api_user():
        """يتحقق من التوكن بترويسة Authorization فقط. يرجع (user, token) أو يوقف الطلب."""
        key = f'ext|{request.remote_addr}'
        if auth_limiter.is_blocked(key):
            abort(429)
        header = request.headers.get('Authorization', '')
        token = header[7:].strip() if header.lower().startswith('bearer ') else ''
        row = None
        if token.startswith(PREFIX) and len(token) < 200:
            row = ExtToken.query.filter_by(token_hash=token_hash(token)).first()
        if row is None:
            auth_limiter.record(key)
            abort(401)
        row.last_used_at = utc_now()
        db.session.commit()
        return row.user, row

    def reply(data, status=200):
        response = jsonify(data)
        response.status_code = status
        response.headers['Cache-Control'] = 'no-store'
        return response

    @app.errorhandler(401)
    def _unauth(error):
        if request.path.startswith('/api/ext/'):
            return reply({'ok': False, 'error': 'التوكن غير صالح أو أُلغي. اربط الإضافة من جديد.'}, 401)
        return error

    @app.route('/api/ext/ping')
    def ext_ping():
        user, _ = api_user()
        return reply({'ok': True, 'username': user.username})

    @app.route('/api/ext/match')
    def ext_match():
        user, _ = api_user()
        host = request.args.get('host', '')
        rows = Password.query.filter_by(user_id=user.id).order_by(Password.site_name.asc()).all()
        found = [{'id': e.id, 'site_name': e.site_name, 'site_username': e.site_username}
                 for e in rows if host_matches(e, host)]
        return reply({'ok': True, 'items': found[:20]})

    @app.route('/api/ext/secret/<int:entry_id>')
    def ext_secret(entry_id):
        user, _ = api_user()
        origin = request.args.get('origin', '')
        entry = Password.query.filter_by(id=entry_id, user_id=user.id).first()
        if entry is None:
            return reply({'ok': False, 'error': 'السجل غير موجود.'}, 404)
        if not origin_ok(origin):
            return reply({'ok': False, 'error': 'التعبئة مسموحة فقط على مواقع HTTPS.'}, 400)
        if not host_matches(entry, origin):
            return reply({'ok': False, 'error': 'هذا السجل لا يخص هذا الموقع.'}, 403)
        plain = deps.safe_decrypt(entry.encrypted_password)
        if plain is None:
            return reply({'ok': False, 'error': 'تعذر فك التشفير.'}, 500)
        deps.log_activity(user.id, 'ext_fill', f'{entry.site_name} @ {normalize_host(origin)}'[:200])
        return reply({'ok': True, 'username': entry.site_username, 'password': plain})

    # ---------------- إدارة التوكنات (من صفحة الإعدادات، بجلسة الموقع العادية)
    @app.route('/settings/extension', methods=['POST'])
    @deps.login_required
    def ext_create():
        user = deps.current_user()
        if ExtToken.query.filter_by(user_id=user.id).count() >= 5:
            flash('وصلت للحد الأقصى (5 أجهزة). ألغِ جهازاً قبل ربط جهاز جديد.', 'error')
            return redirect(url_for('settings'))
        name = (request.form.get('name') or deps.device_label()).strip()[:80] or 'Chrome'
        token = PREFIX + secrets.token_urlsafe(32)
        db.session.add(ExtToken(user_id=user.id, token_hash=token_hash(token), name=name))
        db.session.commit()
        deps.log_activity(user.id, 'ext_pair', name)
        response = app.make_response(render_template('ext_token.html', token=token, name=name))
        response.headers['Cache-Control'] = 'no-store'
        return response

    @app.route('/settings/extension/<int:token_id>/revoke', methods=['POST'])
    @deps.login_required
    def ext_revoke(token_id):
        user = deps.current_user()
        row = db.session.get(ExtToken, token_id)
        if row is None or row.user_id != user.id:
            abort(404)
        db.session.delete(row)
        db.session.commit()
        deps.log_activity(user.id, 'ext_revoke', row.name)
        flash('تم إلغاء ربط الإضافة.', 'success')
        return redirect(url_for('settings'))
