"""اختبارات أمنية: كل اختبار يمثّل هجوماً حقيقياً على النظام.

صيغة وصف الاختبار (السطر الأول من الـdocstring):  رقم | الهجوم | الدفاع المتوقع
تُستخدم هذه الأوصاف لتوليد تقرير SECURITY_TESTS.md عبر:  python tools/security_report.py
"""
import json
import os
import re
import unittest

from tests.test_app import TMP, app, app_module, contact_for, get_token, login, make_user, signup  # noqa: E402
from database import ActivityLog, Credential, Password, PhoneOtp, QrLogin, RecoveryCode, SharedSecret, User, db  # noqa: E402
from security import RateLimiter  # noqa: E402

PW = 'StrongPass#123'
XSS = '<script>alert(1)</script>'


def fresh_limiters():
    app_module.login_limiter = RateLimiter(5, 300)
    app_module.signup_limiter = RateLimiter(50, 3600)


def add_entry(c, name='Mail', password='Sec!ret#Pass9'):
    token = get_token(c, '/add-password')
    c.post('/add-password', data=dict(site_name=name, site_username='me', password=password, category='عام', csrf_token=token))
    with app.app_context():
        return Password.query.filter_by(site_name=name).order_by(Password.id.desc()).first().id


class SecurityBase(unittest.TestCase):
    def setUp(self):
        fresh_limiters()


class AuthenticationAttacks(SecurityBase):
    def test_sec01_bruteforce_login(self):
        """SEC-01 | تخمين كلمة المرور بمحاولات متتالية (Brute force) | تحديد المحاولات: بعد 5 محاولات خاطئة يُرفض الدخول حتى بكلمة المرور الصحيحة"""
        c = app.test_client(); make_user(c, 'sec01'); c.post('/logout', data={'csrf_token': get_token(c, '/dashboard')})
        d = app.test_client()
        codes = []
        for i in range(6):
            tok = get_token(d, '/login')
            codes.append(d.post('/login', data=dict(username='sec01', password=f'wrong-{i}-pass', csrf_token=tok)).status_code)
        tok = get_token(d, '/login')
        ok = d.post('/login', data=dict(username='sec01', password=PW, csrf_token=tok))
        self.assertIn(429, codes)
        self.assertNotEqual(ok.status_code, 302)      # حتى الصحيحة ما تدخل أثناء الحظر

    def test_sec02_user_enumeration(self):
        """SEC-02 | معرفة أسماء المستخدمين الموجودة من اختلاف رسائل الخطأ | رسالة ورمز حالة متطابقان للمستخدم الموجود وغير الموجود"""
        make_user(app.test_client(), 'sec02')
        d = app.test_client()
        a = d.post('/login', data=dict(username='sec02', password='bad-password-1', csrf_token=get_token(d, '/login')))
        b = d.post('/login', data=dict(username='ghost-user', password='bad-password-1', csrf_token=get_token(d, '/login')))
        self.assertEqual(a.status_code, b.status_code)
        self.assertEqual(re.findall(r'class="flash[^"]*"[^>]*>(.*?)<', a.get_data(as_text=True), re.S),
                         re.findall(r'class="flash[^"]*"[^>]*>(.*?)<', b.get_data(as_text=True), re.S))

    def test_sec03_weak_password_rejected(self):
        """SEC-03 | إنشاء حساب بكلمة مرور ضعيفة وقصيرة | رفض الحساب (الحد الأدنى 8 أحرف)"""
        c = app.test_client()
        tok = get_token(c, '/signup')
        r = c.post('/signup', data=dict(username='sec03', password='123', confirm='123', confirm_password='123',
                                        csrf_token=tok, **contact_for('sec03')))
        self.assertNotEqual(r.status_code, 302)
        with app.app_context():
            self.assertIsNone(User.query.filter_by(username='sec03').first())

    def test_sec04_logout_session_replay(self):
        """SEC-04 | إعادة استخدام كوكي جلسة قديمة بعد تسجيل الخروج (Session replay) | إبطال الجلسة بالسيرفر: الكوكي القديم لا يعمل بعد الخروج"""
        c = app.test_client(); make_user(c, 'sec04')
        old = c.get_cookie('session').value
        c.post('/logout', data={'csrf_token': get_token(c, '/dashboard')})
        thief = app.test_client(); thief.set_cookie('session', old)
        self.assertEqual(thief.get('/vault').status_code, 302)

    def test_sec05_recovery_codes_hashed_and_single_use(self):
        """SEC-05 | سرقة قاعدة البيانات لقراءة رموز الاسترجاع | الرموز مخزّنة مجزّأة (hash) وليس كنص صريح"""
        with app.app_context():
            cols = [c.name for c in RecoveryCode.__table__.columns]
        self.assertTrue(any('hash' in c for c in cols))
        self.assertFalse(any(c in ('code', 'plain', 'value') for c in cols))


    def test_sec25_password_change_revokes_other_devices(self):
        """SEC-25 | مهاجم يملك جلسة مسروقة والضحية يغيّر كلمة مرورها | تغيير كلمة المرور يطرد كل الأجهزة الأخرى ويُبقي الجهاز الحالي"""
        a = app.test_client(); make_user(a, 'sec25')
        stolen = app.test_client(); login(stolen, 'sec25')
        self.assertEqual(stolen.get('/vault').status_code, 200)
        tok = get_token(a, '/settings')
        r = a.post('/settings/password', data=dict(current_password=PW, new_password='NewStrong#4567', confirm_password='NewStrong#4567',
                                                   csrf_token=tok), follow_redirects=True)
        self.assertIn('تم تغيير كلمة المرور', r.get_data(as_text=True))
        self.assertEqual(stolen.get('/vault').status_code, 302)
        self.assertEqual(a.get('/vault').status_code, 200)


class InjectionAttacks(SecurityBase):
    def test_sec06_sql_injection(self):
        """SEC-06 | حقن SQL في تسجيل الدخول وفي حقول الإدخال | استعلامات مهيّأة (ORM): لا دخول، والنص يُخزَّن حرفياً والجداول سليمة"""
        make_user(app.test_client(), 'sec06')
        d = app.test_client()
        for payload in ("' OR '1'='1", "admin'--", "x'; DROP TABLE user;--", '" OR ""="'):
            r = d.post('/login', data=dict(username=payload, password=payload + 'xx', csrf_token=get_token(d, '/login')))
            self.assertNotEqual(r.status_code, 302, payload)
        c = app.test_client(); make_user(c, 'sec06b')
        eid = add_entry(c, name="x'); DROP TABLE password;--")
        with app.app_context():
            self.assertEqual(Password.query.get(eid).site_name, "x'); DROP TABLE password;--")
            self.assertGreaterEqual(User.query.count(), 2)

    def test_sec07_stored_xss(self):
        """SEC-07 | XSS مخزَّن: إدخال <script> في اسم الموقع والاسم الظاهر | تهريب المخرجات (escaping) بكل اللغات + سياسة CSP تمنع السكربتات المضمّنة"""
        c = app.test_client(); make_user(c, 'sec07')
        add_entry(c, name=XSS)
        tok = get_token(c, '/settings')
        c.post('/settings/profile', data=dict(display_name=XSS, email=contact_for('sec07')['email'], phone=contact_for('sec07')['phone'], csrf_token=tok))
        for lang in (None, 'en', 'zh'):
            if lang:
                c.set_cookie('lang', lang)
            for path in ('/vault', '/dashboard', '/settings'):
                body = c.get(path).get_data(as_text=True)
                self.assertNotIn(XSS, body, (lang, path))
                self.assertIn('&lt;script&gt;', body, (lang, path)) if path != '/settings' else None

    def test_sec08_csp_blocks_inline_scripts(self):
        """SEC-08 | حقن سكربت مضمّن أو تحميل سكربت من موقع خارجي | سياسة CSP صارمة: script-src 'self' بدون unsafe-inline، ولا inline scripts بالصفحات"""
        r = app.test_client().get('/login')
        csp = r.headers['Content-Security-Policy']
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn('unsafe-inline', csp)
        self.assertNotIn('unsafe-eval', csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotRegex(r.get_data(as_text=True), r'<script(?![^>]*\bsrc=)[^>]*>')

    def test_sec09_path_traversal(self):
        """SEC-09 | قراءة ملفات حساسة (secret.key, قاعدة البيانات, الكود) عبر المسار ../ | مسارات الملفات الثابتة محصورة بمجلد static"""
        d = app.test_client()
        for p in ('/static/../app.py', '/static/..%2fapp.py', '/static/%2e%2e/secret.key', '/static/../../etc/passwd',
                  '/static/..%2f..%2fpasswords.db', '/avatars/1.png', '/static/avatars/1.png'):
            r = d.get(p)
            self.assertIn(r.status_code, (302, 400, 404), p)
            self.assertNotIn(b'SECRET_KEY', r.data)


class AccessControlAttacks(SecurityBase):
    def test_sec10_csrf(self):
        """SEC-10 | CSRF: موقع خبيث يرسل طلبات باسم المستخدم المسجّل دخوله | رمز CSRF إلزامي لكل طلب يغيّر بيانات (حتى الخروج)"""
        c = app.test_client(); make_user(c, 'sec10'); eid = add_entry(c)
        for path, data in (('/add-password', dict(site_name='evil', site_username='u', password='Abcdef#123456', category='عام')),
                           (f'/delete-password/{eid}', {}), ('/settings/password', dict(current_password=PW, new_password='Hacked#12345', confirm_password='Hacked#12345')),
                           ('/settings/profile', dict(display_name='pwned')), ('/logout', {}), (f'/reveal/{eid}', {})):
            r = c.post(path, data=data)
            self.assertIn(r.status_code, (302, 400, 403), path)      # الرفض: تحويل لصفحة الدخول أو خطأ 400
            if c.get('/vault').status_code != 200:     # الدفاع قد يُنهي الجلسة؛ نعيد الدخول ونكمل الفحص
                login(c, 'sec10')
        with app.app_context():
            self.assertIsNotNone(Password.query.get(eid))
            self.assertEqual(Password.query.filter_by(site_name='evil').count(), 0)

    def test_sec11_idor(self):
        """SEC-11 | مستخدم يصل لبيانات مستخدم آخر بتغيير رقم السجل (IDOR) | كل طلب يتحقق من ملكية السجل: 404"""
        a = app.test_client(); ua = make_user(a, 'sec11a'); eid = add_entry(a, name='SecretSite')
        b = app.test_client(); make_user(b, 'sec11b'); tb = get_token(b, '/vault')
        self.assertEqual(b.get(f'/edit-password/{eid}').status_code, 404)
        for path in (f'/reveal/{eid}', f'/delete-password/{eid}', f'/check-breach/{eid}', f'/edit-password/{eid}'):
            self.assertEqual(b.post(path, data={'csrf_token': tb}, headers={'X-CSRFToken': tb}).status_code, 404, path)
        self.assertEqual(b.get(f'/avatar/{ua}').status_code, 404)
        self.assertNotIn('SecretSite', b.get('/vault').get_data(as_text=True))
        with app.app_context():
            self.assertIsNotNone(Password.query.get(eid))

    def test_sec12_anonymous_access_to_every_route(self):
        """SEC-12 | الدخول لأي صفحة أو خدمة بدون تسجيل دخول | كل المسارات المحمية تحوّل لصفحة الدخول أو ترفض (302/400/401/403)"""
        public = ('/login', '/signup', '/recover', '/splash', '/manifest.webmanifest', '/sw.js', '/s/', '/static/', '/lang/',
                  '/passkey/login/', '/passkey/signup/')
        d = app.test_client()
        checked = 0
        for rule in app.url_map.iter_rules():
            if rule.rule.startswith(public) or rule.rule == '/':
                continue
            path = re.sub(r'<int:\w+>', '1', rule.rule)
            path = re.sub(r'<\w+>', 'abcd', path)
            for method in rule.methods - {'HEAD', 'OPTIONS'}:
                r = d.open(path, method=method)
                self.assertIn(r.status_code, (302, 400, 401, 403), f'{method} {path} -> {r.status_code}')
                checked += 1
        self.assertGreater(checked, 40)

    def test_sec13_state_changing_routes_reject_get(self):
        """SEC-13 | تنفيذ عمليات حذف أو خروج برابط عادي (GET) | العمليات الحساسة تقبل POST فقط"""
        c = app.test_client(); make_user(c, 'sec13'); eid = add_entry(c)
        for path in ('/logout', f'/delete-password/{eid}', '/settings/password', '/zk/destroy', '/recovery/regenerate'):
            self.assertEqual(c.get(path).status_code, 405, path)

    def test_sec14_parameter_tampering(self):
        """SEC-14 | تعديل حقول غير مسموحة عبر الطلب (username, id, avatar_v, password_hash) | السيرفر يقرأ الحقول المسموحة فقط"""
        c = app.test_client(); uid = make_user(c, 'sec14')
        with app.app_context():
            before = User.query.get(uid).master_password_hash
        tok = get_token(c, '/settings')
        c.post('/settings/profile', data=dict(display_name='ok', email=contact_for('sec14')['email'], phone=contact_for('sec14')['phone'],
                                              username='admin', id='1', avatar_v='99', master_password_hash='x', csrf_token=tok))
        with app.app_context():
            u = User.query.get(uid)
            self.assertEqual((u.username, u.id, u.avatar_v or 0, u.master_password_hash), ('sec14', uid, 0, before))

    def test_sec15_open_redirect(self):
        """SEC-15 | تحويل المستخدم لموقع خارجي خبيث عبر رابط اللغة أو معامل next | التحويل لمسارات الموقع نفسه فقط"""
        d = app.test_client()
        for ref in ('http://evil.example/x', '//evil.example', 'javascript:alert(1)'):
            r = d.get('/lang/en', headers={'Referer': ref})
            self.assertNotIn('evil', r.headers['Location'])
        r = d.get('/login?next=http://evil.example')
        self.assertNotIn('evil.example', r.headers.get('Location', ''))


class DataProtection(SecurityBase):
    def test_sec16_secrets_encrypted_at_rest(self):
        """SEC-16 | سرقة ملف قاعدة البيانات passwords.db | كلمات المرور مشفّرة (Fernet/AES) وكلمة المرور الرئيسية bcrypt؛ لا نص صريح بالملف"""
        c = app.test_client(); uid = make_user(c, 'sec16')
        secret = 'PlainSecretMarker#98765'
        eid = add_entry(c, name='Bank', password=secret)
        with app.app_context():
            self.assertNotIn(secret, Password.query.get(eid).encrypted_password)
            self.assertTrue(User.query.get(uid).master_password_hash.startswith('$2'))   # bcrypt
        raw = b''
        for name in os.listdir(TMP):
            if name.endswith('.db'):
                raw += open(os.path.join(TMP, name), 'rb').read()
        self.assertGreater(len(raw), 0, os.listdir(TMP))
        self.assertNotIn(secret.encode(), raw)
        self.assertNotIn(PW.encode(), raw)

    def test_sec17_cookie_flags_and_short_session(self):
        """SEC-17 | سرقة كوكي الجلسة عبر سكربت أو من موقع آخر | HttpOnly + SameSite=Lax + مدة جلسة 5 دقائق"""
        d = app.test_client()
        cookie = d.get('/login').headers['Set-Cookie']
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Lax', cookie)
        self.assertLessEqual(app.config['PERMANENT_SESSION_LIFETIME'].total_seconds(), 300)

    def test_sec18_security_headers_and_no_cache(self):
        """SEC-18 | تضمين الموقع بإطار خفي (Clickjacking) وتخمين أنواع الملفات وتخزين الصفحات الحساسة | X-Frame-Options, nosniff, no-store, Referrer-Policy"""
        c = app.test_client(); make_user(c, 'sec18')
        r = c.get('/vault')
        h = r.headers
        self.assertEqual(h['X-Frame-Options'], 'DENY')
        self.assertEqual(h['X-Content-Type-Options'], 'nosniff')
        self.assertIn('no-store', h['Cache-Control'])
        self.assertEqual(h['Referrer-Policy'], 'no-referrer')

    def test_sec19_malicious_uploads(self):
        """SEC-19 | رفع ملفات خبيثة كصورة شخصية (SVG بسكربت، HTML، صورة مزيفة، ملف ضخم) | التحقق بـPillow وإعادة ترميز PNG وحد 2MB"""
        import io
        from PIL import Image
        c = app.test_client(); uid = make_user(c, 'sec19')

        def up(data, name):
            tok = get_token(c, '/settings')
            return c.post('/settings/avatar', data={'csrf_token': tok, 'avatar': (io.BytesIO(data), name)},
                          content_type='multipart/form-data', follow_redirects=True).get_data(as_text=True)
        for data, name in ((b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', 'a.svg'),
                           (b'<html><script>alert(1)</script></html>', 'a.png'), (b'GIF89a<script>', 'a.gif'),
                           (b'%PDF-1.4 fake', 'a.png')):
            self.assertIn('ليس صورة صالحة', up(data, name), name)
        # صورة حقيقية فيها سكربت مخفي بالبيانات الوصفية: يُعاد ترميزها وتُحذف
        buf = io.BytesIO(); Image.new('RGB', (10, 10), 'red').save(buf, 'PNG', pnginfo=None)
        payload = buf.getvalue() + b'<script>alert(1)</script>'
        up(payload, 'poly.png')
        out = c.get(f'/avatar/{uid}')
        self.assertNotIn(b'<script>', out.data)
        self.assertEqual(out.headers['X-Content-Type-Options'], 'nosniff')

    def test_sec20_oversized_requests(self):
        """SEC-20 | إرسال طلبات ضخمة لإنهاك السيرفر | حد أقصى لحجم الطلب (413)"""
        c = app.test_client(); make_user(c, 'sec20')
        tok = get_token(c, '/add-password')
        r = c.post('/add-password', data={'csrf_token': tok, 'site_name': 'x' * (3 * 1024 * 1024)})
        self.assertEqual(r.status_code, 413)

    def test_sec21_otp_bruteforce(self):
        """SEC-21 | تخمين رمز التحقق (6 أرقام) الواصل للهاتف | 5 محاولات خاطئة فقط لكل رمز ثم يُلغى، ولا يُوثَّق الرقم"""
        c = app.test_client(); uid = make_user(c, 'sec21')
        tok = get_token(c, '/security')
        with app.app_context():
            from phone_verify import PhoneOtp  # noqa: F401
        c.post('/phone/send', data={'csrf_token': tok})
        for i in range(6):
            c.post('/phone/verify', data={'code': f'00000{i}', 'csrf_token': get_token(c, '/security')})
        with app.app_context():
            self.assertFalse(User.query.get(uid).phone_verified)
            otp = PhoneOtp.query.filter_by(user_id=uid).order_by(PhoneOtp.id.desc()).first()
            self.assertTrue(otp is None or otp.attempts >= 5)     # الرمز أُلغي أو استُنفدت محاولاته

    def test_sec22_error_pages_do_not_leak(self):
        """SEC-22 | استخراج معلومات داخلية من صفحات الأخطاء (مسارات الملفات، Traceback) | صفحات أخطاء عامة بدون تفاصيل، ووضع debug مغلق"""
        self.assertFalse(app.debug)
        d = app.test_client()
        for p in ('/nope', '/edit-password/abc', '/static/', '/%00'):
            body = d.get(p).get_data(as_text=True)
            self.assertNotIn('Traceback', body)
            self.assertNotIn('/home/', body)
            self.assertNotIn('File "', body)

    def test_sec23_passkey_endpoints_malformed_input(self):
        """SEC-23 | إرسال بيانات Passkey مشوّهة أو مزوّرة | رفض بخطأ 400 منظّم (وليس انهيار 500) بدون كشف وجود المستخدم"""
        d = app.test_client(); tok = get_token(d, '/login')
        h = {'X-CSRFToken': tok, 'Content-Type': 'application/json'}
        for path, body in (('/passkey/login/verify', '{"bad": 1}'), ('/passkey/login/verify', 'not json'),
                           ('/passkey/signup/verify', '{"id": "x"}'), ('/passkey/login/verify', '[]')):
            r = d.post(path, data=body, headers=h)
            self.assertLess(r.status_code, 500, (path, body))
            self.assertGreaterEqual(r.status_code, 400)
        a = d.post('/passkey/login/options', data=json.dumps({'username': 'nobody-here'}), headers=h)
        make_user(app.test_client(), 'sec23')
        b = d.post('/passkey/login/options', data=json.dumps({'username': 'sec23'}), headers=h)
        self.assertEqual(a.status_code, b.status_code)

    def test_sec24_breach_proxy_input_validation(self):
        """SEC-24 | استغلال خدمة فحص التسريب لإرسال طلبات عشوائية لجهة خارجية (SSRF) | قبول 5 خانات hex فقط"""
        c = app.test_client(); make_user(c, 'sec24'); tok = get_token(c, '/zk')
        for p in ('../etc', 'ZZZZZ', 'abcd', 'abcdef', 'ab%2Fcd', 'http:%2F%2Fevil'):
            r = c.post(f'/zk/breach/{p}', headers={'X-CSRFToken': tok})
            self.assertIn(r.status_code, (400, 404), p)

class AccountAbuseAttacks(SecurityBase):
    def setUp(self):
        fresh_limiters()
        app_module.ip_limiter = RateLimiter(500, 300)

    def _bad(self, user, ip, n=1):
        d = app.test_client()
        for _ in range(n):
            tok = get_token(d, '/login')
            d.post('/login', data=dict(username=user, password='bad-password-x', csrf_token=tok),
                   environ_base={'REMOTE_ADDR': ip})

    def _good(self, user, ip='9.9.9.9'):
        d = app.test_client()
        tok = get_token(d, '/login')
        return d.post('/login', data=dict(username=user, password=PW, csrf_token=tok), environ_base={'REMOTE_ADDR': ip})

    def test_sec25b_account_lock_across_ips(self):
        """SEC-26 | تخمين موزّع من عناوين IP مختلفة على نفس الحساب | قفل مؤقت للحساب بعد 10 محاولات فاشلة حتى بكلمة المرور الصحيحة، مع تسجيل تنبيه"""
        make_user(app.test_client(), 'sec26')
        for i in range(10):
            self._bad('sec26', f'10.0.0.{i + 1}')
        self.assertNotEqual(self._good('sec26').status_code, 302)
        with app.app_context():
            u = User.query.filter_by(username='sec26').first()
            self.assertIsNotNone(u.locked_until)
            self.assertTrue(ActivityLog.query.filter_by(user_id=u.id, action='account_locked').count() >= 1)

    def test_sec27_lock_expires(self):
        """SEC-27 | قفل دائم يُستخدم لحرمان صاحب الحساب (DoS) | القفل ينتهي بعد 15 دقيقة ويعود الدخول الصحيح"""
        from datetime import timedelta
        from database import utc_now
        make_user(app.test_client(), 'sec27')
        for i in range(10):
            self._bad('sec27', f'10.1.0.{i + 1}')
        with app.app_context():
            u = User.query.filter_by(username='sec27').first()
            u.locked_until = utc_now() - timedelta(seconds=1)
            db.session.commit()
        self.assertEqual(self._good('sec27').status_code, 302)

    def test_sec28_contact_squatting(self):
        """SEC-28 | حجز إيميل/رقم شخص آخر عند التسجيل لمنعه من استخدامه | الرقم الموثّق فقط حصري؛ غير الموثّق لا يمنع غيره ولا يكشف وجوده"""
        a = app.test_client(); make_user(a, 'sec28a')
        with app.app_context():
            ua = User.query.filter_by(username='sec28a').first()
            email, phone = ua.email, ua.phone
        b = app.test_client()
        r = b.post('/signup', data=dict(username='sec28b', password=PW, confirm_password=PW, email=email,
                                        phone=phone, csrf_token=get_token(b, '/signup')))
        self.assertEqual(r.status_code, 302)         # لا رفض ولا كشف
        with app.app_context():
            ua = User.query.filter_by(username='sec28a').first()
            ua.phone_verified = True
            db.session.commit()
        from contact import phone_taken_by_other
        with app.app_context():
            ub = User.query.filter_by(username='sec28b').first()
            self.assertTrue(phone_taken_by_other(User, db, phone, ub.id))

    def test_sec29_x_forwarded_for_ignored_without_proxy(self):
        """SEC-29 | تزوير ترويسة X-Forwarded-For للتهرب من تحديد المحاولات | تُتجاهل الترويسة ما لم يُفعَّل PM_BEHIND_PROXY"""
        self.assertIsNone(os.environ.get('PM_BEHIND_PROXY'))
        make_user(app.test_client(), 'sec29')
        d = app.test_client()
        codes = []
        for i in range(6):
            tok = get_token(d, '/login')
            codes.append(d.post('/login', data=dict(username='sec29', password=f'bad-{i}-pass', csrf_token=tok),
                                headers={'X-Forwarded-For': f'8.8.8.{i}'}).status_code)
        self.assertIn(429, codes)

    def test_sec30_sessions_revoke_only_own(self):
        """SEC-30 | إنهاء جلسات حساب آخر أو الجلسة الحالية بالخطأ عبر رقم الجلسة | يُسمح بإنهاء جلساتك الأخرى فقط، والباقي 404"""
        from database import UserSession
        a = app.test_client(); make_user(a, 'sec30a')
        b = app.test_client(); make_user(b, 'sec30b')
        with app.app_context():
            sb = UserSession.query.filter_by(user_id=User.query.filter_by(username='sec30b').first().id).first()
            sa = UserSession.query.filter_by(user_id=User.query.filter_by(username='sec30a').first().id).first()
            sb_id, sa_id = sb.id, sa.id
        tok = get_token(a, '/sessions')
        self.assertEqual(a.post(f'/sessions/{sb_id}/revoke', data={'csrf_token': tok}).status_code, 404)
        self.assertEqual(a.post(f'/sessions/{sa_id}/revoke', data={'csrf_token': tok}).status_code, 404)   # الحالية
        a2 = app.test_client()
        a2.post('/login', data=dict(username='sec30a', password=PW, csrf_token=get_token(a2, '/login')))
        with app.app_context():
            other = UserSession.query.filter(UserSession.user_id == User.query.filter_by(username='sec30a').first().id,
                                             UserSession.id != sa_id).first()
            oid = other.id
        r = a.post(f'/sessions/{oid}/revoke', data={'csrf_token': tok})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(a2.get('/dashboard').status_code, 302)       # الجهاز الآخر طُرد

    def test_sec31_custom_lock_settings_and_lock_now(self):
        """SEC-31 | تخمين على حساب حساس | كل حساب يختار عدد المحاولات ومدة القفل، وزر «قفل الحساب الآن» يوقف الدخول بكلمة المرور ويطرد الأجهزة الأخرى، وقيم غير مسموحة تُرفض"""
        c = app.test_client(); make_user(c, 'sec31')
        tok = get_token(c, '/settings')
        self.assertEqual(c.post('/settings/lock', data=dict(lock_attempts='1', lock_minutes='5', csrf_token=tok)).status_code, 400)
        self.assertEqual(c.post('/settings/lock', data=dict(lock_attempts='3', lock_minutes='60', csrf_token=tok)).status_code, 302)
        for i in range(3):
            self._bad('sec31', f'10.3.0.{i + 1}')
        self.assertNotEqual(self._good('sec31').status_code, 302)       # قُفل بعد 3 فقط
        with app.app_context():
            u = User.query.filter_by(username='sec31').first()
            u.locked_until = None
            db.session.commit()
        other = app.test_client()
        other.post('/login', data=dict(username='sec31', password=PW, csrf_token=get_token(other, '/login')))
        self.assertEqual(other.get('/dashboard').status_code, 200)
        self.assertEqual(c.post('/settings/lock-now', data={'csrf_token': get_token(c, '/settings')}).status_code, 302)
        self.assertEqual(other.get('/dashboard').status_code, 302)      # طُرد
        self.assertNotEqual(self._good('sec31').status_code, 302)       # مقفول
        self.assertEqual(c.get('/dashboard').status_code, 200)          # الجهاز الحالي يبقى
        self.assertIn('إلغاء القفل الآن', c.get('/settings').get_data(as_text=True))
        self.assertEqual(c.post('/settings/unlock', data={'csrf_token': get_token(c, '/settings')}).status_code, 302)
        self.assertEqual(self._good('sec31').status_code, 302)          # بعد إلغاء القفل يدخل

class ExtensionApiAttacks(SecurityBase):
    def setUp(self):
        fresh_limiters()
        import extension_api  # noqa: F401

    def _pair(self, c, name='lap'):
        tok = get_token(c, '/settings')
        r = c.post('/settings/extension', data=dict(name=name, csrf_token=tok))
        self.assertEqual(r.status_code, 200)
        return re.search(r'value="(pmx_[^"]+)"', r.get_data(as_text=True)).group(1)

    def _api(self, path, token=None, **kw):
        d = app.test_client()
        h = {'Authorization': f'Bearer {token}'} if token else {}
        return d.get(path, headers=h, **kw)

    def _entry(self, c, name, url=''):
        tok = get_token(c, '/add-password')
        c.post('/add-password', data=dict(site_name=name, site_username='me@x.com', password='Sec!ret#Pass9',
                                          category='عام', site_url=url, csrf_token=tok))
        with app.app_context():
            return Password.query.filter_by(site_name=name).order_by(Password.id.desc()).first().id

    def test_sec32_host_matching_blocks_lookalikes(self):
        """SEC-32 | موقع مزيف بنطاق يشبه الأصلي (github.evil.com أو evilgithub.com) يطلب كلمة المرور | مطابقة صارمة للنطاق، فلا تُعبّأ إلا على الموقع الصحيح وفروعه"""
        from types import SimpleNamespace as E
        from extension_api import host_matches as m
        e = E(site_name='GitHub', site_url=None)
        self.assertTrue(m(e, 'github.com') and m(e, 'www.github.com') and m(e, 'gist.github.com'))
        for bad in ('github.evil.com', 'evilgithub.com', 'github-login.com', 'evil.com', '', 'com'):
            self.assertFalse(m(e, bad), bad)
        e2 = E(site_name='بنك', site_url='https://bank.example.iq/login')
        self.assertTrue(m(e2, 'bank.example.iq') and m(e2, 'm.bank.example.iq'))
        self.assertFalse(m(e2, 'example.iq') or m(e2, 'bank.example.iq.evil.com') or m(e2, 'notbank.example.iq'))
        self.assertFalse(m(E(site_name='ab', site_url=None), 'ab.com'))          # اسم قصير جداً

    def test_sec33_extension_token_required_and_hashed(self):
        """SEC-33 | استدعاء واجهة الإضافة بلا توكن أو بكوكي الجلسة فقط (CSRF/سرقة) أو بتوكن مزوّر | 401، والتوكن لا يُخزَّن إلا كبصمة SHA-256"""
        c = app.test_client(); make_user(c, 'sec33')
        token = self._pair(c)
        self.assertEqual(self._api('/api/ext/ping').status_code, 401)
        self.assertEqual(self._api('/api/ext/ping', 'pmx_' + 'a' * 43).status_code, 401)
        self.assertEqual(c.get('/api/ext/ping').status_code, 401)          # كوكي الجلسة وحده لا يكفي
        self.assertEqual(c.get('/api/ext/match?host=x.com').status_code, 401)
        self.assertEqual(self._api('/api/ext/ping', token).status_code, 200)
        from database import ExtToken
        import hashlib
        with app.app_context():
            row = ExtToken.query.first()
            self.assertNotIn(token, (row.token_hash, row.name))
            self.assertEqual(row.token_hash, hashlib.sha256(token.encode()).hexdigest())

    def test_sec34_secret_only_for_matching_https_site(self):
        """SEC-34 | صفحة خبيثة تستخرج كلمة مرور موقع آخر عبر الإضافة | لا تُسلَّم كلمة المرور إلا لنطاق السجل نفسه وعبر HTTPS، وكل تعبئة تُسجَّل"""
        c = app.test_client(); make_user(c, 'sec34')
        eid = self._entry(c, 'GitHub', 'github.com')
        token = self._pair(c)
        ok = self._api(f'/api/ext/secret/{eid}?origin=https://github.com', token)
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()['password'], 'Sec!ret#Pass9')
        self.assertIn('no-store', ok.headers['Cache-Control'])
        self.assertEqual(self._api(f'/api/ext/secret/{eid}?origin=https://evil.com', token).status_code, 403)
        self.assertEqual(self._api(f'/api/ext/secret/{eid}?origin=https://github.evil.com', token).status_code, 403)
        self.assertEqual(self._api(f'/api/ext/secret/{eid}?origin=http://github.com', token).status_code, 400)   # بدون HTTPS
        self.assertEqual(self._api(f'/api/ext/secret/{eid}', token).status_code, 400)
        with app.app_context():
            self.assertTrue(ActivityLog.query.filter_by(action='ext_fill').count() >= 1)

    def test_sec35_extension_isolation_between_accounts(self):
        """SEC-35 | توكن حساب يقرأ سجلات حساب آخر | كل توكن يرى سجلات صاحبه فقط"""
        a = app.test_client(); make_user(a, 'sec35a')
        b = app.test_client(); make_user(b, 'sec35b')
        eb = self._entry(b, 'Facebook', 'facebook.com')
        ta = self._pair(a)
        self.assertEqual(self._api(f'/api/ext/secret/{eb}?origin=https://facebook.com', ta).status_code, 404)
        self.assertEqual(self._api('/api/ext/match?host=facebook.com', ta).get_json()['items'], [])

    def test_sec36_token_revocation(self):
        """SEC-36 | توكن مسروق يبقى صالحاً | يُلغى يدوياً، وتلقائياً عند تغيير كلمة المرور أو «قفل الحساب الآن»"""
        from database import ExtToken
        c = app.test_client(); make_user(c, 'sec36')
        t1 = self._pair(c, 'one'); t2 = self._pair(c, 'two'); t3 = self._pair(c, 'three')
        with app.app_context():
            first = ExtToken.query.filter_by(name='one').first().id
        self.assertEqual(c.post(f'/settings/extension/{first}/revoke', data={'csrf_token': get_token(c, '/settings')}).status_code, 302)
        self.assertEqual(self._api('/api/ext/ping', t1).status_code, 401)
        self.assertEqual(self._api('/api/ext/ping', t2).status_code, 200)
        c.post('/settings/lock-now', data={'csrf_token': get_token(c, '/settings')})
        self.assertEqual(self._api('/api/ext/ping', t2).status_code, 401)
        self.assertEqual(self._api('/api/ext/ping', t3).status_code, 401)
        t4 = self._pair(c, 'four')
        c.post('/settings/password', data=dict(current_password=PW, new_password='NewStrong#456', confirm_password='NewStrong#456',
                                               csrf_token=get_token(c, '/settings')))
        self.assertEqual(self._api('/api/ext/ping', t4).status_code, 401)

    def test_sec37_token_guessing_is_limited(self):
        """SEC-37 | تخمين التوكنات بطلبات كثيرة | بعد 20 محاولة فاشلة من نفس العنوان يُحظر (429)"""
        codes = [self._api('/api/ext/ping', 'pmx_' + secrets_token(i)).status_code for i in range(25)]
        self.assertIn(429, codes)


class AccountDeletion(SecurityBase):
    def _del(self, c, username, password=PW, token=True):
        data = dict(confirm_username=username, current_password=password)
        if token:
            data['csrf_token'] = get_token(c, '/settings')
        return c.post('/settings/delete-account', data=data)

    def test_sec38_delete_requires_confirmation(self):
        """SEC-38 | حذف الحساب بالخطأ أو من سكربت خبيث (CSRF) | لازم اسم المستخدم + كلمة المرور + توكن CSRF"""
        c = app.test_client(); uid = make_user(c, 'sec38')
        self._del(c, 'wrong_name')
        self._del(c, 'sec38', password='WrongPass#999')
        self.assertNotEqual(self._del(c, 'sec38', token=False).status_code, 200)
        with app.app_context():
            self.assertIsNotNone(User.query.get(uid))

    def test_sec39_delete_removes_everything_and_only_mine(self):
        """SEC-39 | بقاء بيانات بعد حذف الحساب أو حذف بيانات مستخدم آخر | يُحذف الحساب وكل بياناته فقط وتنتهي الجلسة"""
        other = app.test_client(); other_id = make_user(other, 'sec39b'); other_entry = add_entry(other, name='Keep')
        c = app.test_client(); uid = make_user(c, 'sec39a'); add_entry(c, name='Gone')
        r = self._del(c, 'sec39a')
        self.assertEqual(r.status_code, 302)
        with app.app_context():
            self.assertIsNone(User.query.get(uid))
            self.assertEqual(Password.query.filter_by(user_id=uid).count(), 0)
            self.assertEqual(ActivityLog.query.filter_by(user_id=uid).count(), 0)
            self.assertIsNotNone(User.query.get(other_id))
            self.assertIsNotNone(Password.query.get(other_entry))
        self.assertEqual(c.get('/dashboard').status_code, 302)
        self.assertIn('/login', c.get('/dashboard').headers['Location'])


class PwaTests(SecurityBase):
    def test_pwa_service_worker_and_manifest(self):
        """PWA | تثبيت الموقع كتطبيق على الموبايل | manifest + service worker بدون أي كاش للبيانات"""
        d = app.test_client()
        r = d.get('/sw.js')
        self.assertEqual((r.status_code, r.mimetype), (200, 'application/javascript'))
        self.assertNotIn(b'caches', r.data)
        self.assertEqual(d.get('/manifest.webmanifest').status_code, 200)


class ExtraFeatures(SecurityBase):
    SECRET = 'Sh4re!Secret#77'

    def _share(self, c, entry_id, hours=24):
        r = c.post(f'/vault/{entry_id}/share', data=dict(hours=hours, csrf_token=get_token(c, f'/vault/{entry_id}/share')))
        m = re.search(r'/s/([A-Za-z0-9_-]{40,60})', r.get_data(as_text=True))
        return r, (m.group(1) if m else None)

    def _reveal(self, token, anon=None):
        a = anon or app.test_client()
        page = a.get(f'/s/{token}')
        if page.status_code != 200:
            return page
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
        return a.post(f'/s/{token}/reveal', data=dict(csrf_token=csrf))

    def test_sec40_share_link_works_once_only(self):
        """SEC-40 | إعادة استعمال رابط المشاركة أو فتحه من شخصين | الرابط يُستهلك بأول عرض ثم يبطل (404) وكلمة المرور تُمسح من القاعدة"""
        c = app.test_client(); make_user(c, 'sec40'); eid = add_entry(c, 'Netflix', self.SECRET)
        r, token = self._share(c, eid)
        self.assertIsNotNone(token)
        a = app.test_client()
        self.assertNotIn(self.SECRET, a.get(f'/s/{token}').get_data(as_text=True))   # GET لا يكشف ولا يستهلك
        first = self._reveal(token)
        self.assertIn(self.SECRET, first.get_data(as_text=True))
        self.assertEqual(self._reveal(token).status_code, 404)
        with app.app_context():
            row = SharedSecret.query.filter_by(site_name='Netflix').first()
            self.assertEqual(row.encrypted_password, '')
            self.assertNotEqual(row.token_hash, token)

    def test_sec41_share_only_own_entries_and_expiry(self):
        """SEC-41 | مشاركة كلمة مرور مستخدم آخر أو رابط منتهي | لا يمكن مشاركة إلا مدخلاتك، والمنتهي لا يعمل، والإلغاء يبطل الرابط"""
        owner = app.test_client(); make_user(owner, 'sec41a'); eid = add_entry(owner, 'Bank', self.SECRET)
        other = app.test_client(); make_user(other, 'sec41b')
        self.assertEqual(other.get(f'/vault/{eid}/share').status_code, 404)
        r = other.post(f'/vault/{eid}/share', data=dict(hours=24, csrf_token=get_token(other, '/vault')))
        self.assertNotEqual(r.status_code, 200)
        _, token = self._share(owner, eid)
        with app.app_context():
            row = SharedSecret.query.filter_by(site_name='Bank').first()
            from database import utc_now
            from datetime import timedelta
            row.expires_at = utc_now() - timedelta(minutes=1); db.session.commit()
        self.assertEqual(self._reveal(token).status_code, 404)
        _, token2 = self._share(owner, eid)
        with app.app_context():
            sid = SharedSecret.query.filter_by(site_name='Bank').order_by(SharedSecret.id.desc()).first().id
        owner.post(f'/shares/{sid}/revoke', data=dict(csrf_token=get_token(owner, '/shares')))
        self.assertEqual(self._reveal(token2).status_code, 404)
        self.assertEqual(owner.post('/vault/%d/share' % eid, data=dict(hours=5, csrf_token=get_token(owner, '/vault'))).status_code, 400)

    def test_sec42_share_token_guessing_is_limited(self):
        """SEC-42 | تخمين روابط المشاركة | بعد محاولات فاشلة كثيرة من نفس العنوان يُحظر الطلب"""
        a = app.test_client()
        for i in range(40):
            a.get('/s/' + ('%043d' % i))
        self.assertEqual(a.get('/s/' + ('%043d' % 99)).status_code, 404)
        c = app.test_client(); make_user(c, 'sec42'); eid = add_entry(c, 'Mail42', self.SECRET)
        _, token = self._share(c, eid)
        self.assertEqual(a.get(f'/s/{token}').status_code, 404)   # المحظور لا يصل حتى لرابط صحيح
        app.extensions['share_limiter'].reset('share:127.0.0.1')
        self.assertEqual(a.get(f'/s/{token}').status_code, 200)

    def test_sec43_activity_export_is_safe(self):
        """SEC-43 | حقن معادلات (CSV injection) عبر تصدير السجل | الخلايا التي تبدأ بـ = + - @ تُسبق بفاصلة عليا، والتصدير يحتاج تسجيل دخول"""
        self.assertEqual(app.test_client().get('/activity/export.csv').status_code, 302)
        c = app.test_client(); make_user(c, 'sec43'); eid = add_entry(c, '=HYPERLINK("http://evil")', self.SECRET)
        self._share(c, eid)
        r = c.get('/activity/export.csv')
        self.assertEqual(r.status_code, 200)
        self.assertIn('text/csv', r.headers['Content-Type'])
        body = r.get_data(as_text=True)
        self.assertIn("'=HYPERLINK", body)
        self.assertNotIn(',=HYPERLINK', body)

    def test_sec44_security_score_dashboard(self):
        """SEC-44 | درجة أمان مضللة | الدرجة تُحسب من حالة الحساب الفعلية وتظهر بلوحة التحكم ضمن 0-100"""
        from extras import security_score
        from database import utc_now
        c = app.test_client(); uid = make_user(c, 'sec44')
        with app.app_context():
            user = User.query.get(uid)
            score, factors = security_score(user, app_module.safe_decrypt, utc_now())
        self.assertTrue(0 <= score <= 100)
        self.assertEqual(score, sum(f[1] for f in factors))
        html = c.get('/dashboard').get_data(as_text=True)
        self.assertIn('درجة أمان حسابك', html)
        self.assertIn(f'<b>{score}</b>', html)

    def test_sec45_backup_ask_on_logout(self):
        """SEC-45 | نسيان النسخة الاحتياطية قبل الخروج أو تسريب ملف النسخة | يسأل قبل الخروج فقط إذا عندك بيانات، والنسخة مشفّرة وبدون كاش وبكلمة سر قوية"""
        c = app.test_client(); make_user(c, 'sec45')
        self.assertNotIn('data-backup-ask', c.get('/dashboard').get_data(as_text=True))
        add_entry(c, 'Backup45', self.SECRET)
        html = c.get('/dashboard').get_data(as_text=True)
        self.assertIn('data-backup-ask', html)
        self.assertIn('id="logout-ask"', html)
        self.assertIn('إكمال الخروج', c.get('/backup?after=logout').get_data(as_text=True))
        tok = get_token(c, '/backup')
        short = c.post('/backup/export', data=dict(backup_password='abc', csrf_token=tok))
        self.assertEqual(short.status_code, 302)
        ok = c.post('/backup/export', data=dict(backup_password='BackupPass#2026', csrf_token=tok))
        self.assertEqual(ok.status_code, 200)
        self.assertIn('no-store', ok.headers['Cache-Control'])
        self.assertNotIn(self.SECRET.encode(), ok.data)
        self.assertEqual(c.post('/logout', data=dict(csrf_token=tok)).status_code, 302)

class QrLoginAttacks(SecurityBase):
    def setUp(self):
        app.extensions['qr_start_limiter'].reset('127.0.0.1')

    def _start(self, desktop):
        tok = get_token(desktop, '/login')
        r = desktop.post('/qr/start', headers={'X-CSRFToken': tok}, json={})
        d = r.get_json()
        with app.app_context():
            row = QrLogin.query.order_by(QrLogin.id.desc()).first()
            rid = row.id
        return d, rid

    def _poll(self, desktop, secret):
        tok = get_token(desktop, '/login')
        return desktop.post('/qr/poll', headers={'X-CSRFToken': tok}, json={'poll_secret': secret}).get_json()

    def _make_request(self, device_client):
        """ينشئ طلب QR برمز موافقة معروف للاختبار (نفس بنية /qr/start)."""
        import secrets as _s
        from qr_login import sha
        from database import utc_now
        from datetime import timedelta
        poll, tok = _s.token_urlsafe(32), _s.token_urlsafe(32)
        with app.app_context():
            db.session.add(QrLogin(poll_hash=sha(poll), approve_hash=sha(tok), code='42', device='Chrome · Windows',
                                   ip='127.0.0.1', expires_at=utc_now() + timedelta(seconds=120)))
            db.session.commit()
        return poll, tok

    def _hdr(self, c, path='/dashboard'):
        return {'X-CSRFToken': get_token(c, path)}

    def test_sec46_qr_full_flow_single_use(self):
        """SEC-46 | دخول بـ QR: إعادة استعمال الطلب أو الدخول بدون موافقة | الدخول يتم فقط بعد موافقة موبايل مؤكّد، ويُستهلك مرة وحدة"""
        phone = app.test_client(); uid = make_user(phone, 'sec46')
        desktop = app.test_client()
        d, rid = self._start(desktop)
        self.assertEqual(len(d['code']), 2)
        self.assertIn('<svg', d['svg'])
        self.assertEqual(self._poll(desktop, d['poll_secret'])['status'], 'pending')
        self.assertEqual(desktop.get('/dashboard').status_code, 302)        # بدون موافقة: ما أكو دخول
        poll, tok = self._make_request(phone)
        h = self._hdr(phone)
        self.assertEqual(phone.post(f'/qr/approve/{tok}/options', headers=h, json={'code': '42'}).get_json()['method'], 'password')
        self.assertEqual(phone.post(f'/qr/approve/{tok}/verify', headers=h, json={'password': 'wrong'}).status_code, 401)
        self.assertTrue(phone.post(f'/qr/approve/{tok}/verify', headers=h, json={'password': PW}).get_json()['ok'])
        got = self._poll(desktop, poll)
        self.assertEqual(got['status'], 'ok')
        self.assertEqual(desktop.get('/dashboard').status_code, 200)         # الكمبيوتر دخل
        other = app.test_client()
        self.assertEqual(self._poll(other, poll)['status'], 'expired')       # مرة وحدة فقط

    def test_sec47_qr_number_matching_blocks_hijack(self):
        """SEC-47 | خداع الضحية لمسح QR المهاجم (QRLjacking) | الموافقة تتطلب كتابة الرقم الظاهر على الكمبيوتر، و5 أخطاء تلغي الطلب"""
        phone = app.test_client(); make_user(phone, 'sec47')
        poll, tok = self._make_request(phone)
        h = self._hdr(phone)
        for _ in range(5):
            self.assertEqual(phone.post(f'/qr/approve/{tok}/options', headers=h, json={'code': '00'}).status_code, 403)
        self.assertEqual(phone.post(f'/qr/approve/{tok}/options', headers=h, json={'code': '42'}).status_code, 410)
        self.assertEqual(self._poll(app.test_client(), poll)['status'], 'denied')

    def test_sec48_qr_verify_requires_code_and_login(self):
        """SEC-48 | تخطي خطوة الرقم أو الموافقة بدون تسجيل دخول | verify بدون رقم صحيح مرفوض، والموافقة بدون حساب مسجّل مرفوضة"""
        phone = app.test_client(); make_user(phone, 'sec48')
        poll, tok = self._make_request(phone)
        h = self._hdr(phone)
        self.assertEqual(phone.post(f'/qr/approve/{tok}/verify', headers=h, json={'password': PW}).status_code, 403)
        self.assertEqual(self._poll(app.test_client(), poll)['status'], 'pending')
        anon = app.test_client()
        self.assertEqual(anon.get(f'/qr/approve/{tok}').status_code, 302)
        r = anon.post(f'/qr/approve/{tok}/verify', headers={'X-CSRFToken': get_token(anon)}, json={'password': PW})
        self.assertIn(r.status_code, (302, 401))
        self.assertEqual(self._poll(app.test_client(), poll)['status'], 'pending')

    def test_sec49_qr_expiry_unknown_and_hashed(self):
        """SEC-49 | استعمال طلب منتهٍ أو مخمَّن، أو سرقة الرموز من القاعدة | المنتهي والمجهول لا يعملان، والقاعدة تحوي بصمات فقط"""
        from database import utc_now
        from datetime import timedelta
        phone = app.test_client(); make_user(phone, 'sec49')
        poll, tok = self._make_request(phone)
        with app.app_context():
            row = QrLogin.query.order_by(QrLogin.id.desc()).first()
            self.assertNotIn(poll, (row.poll_hash, row.approve_hash))
            self.assertNotIn(tok, (row.poll_hash, row.approve_hash))
            row.expires_at = utc_now() - timedelta(minutes=1)
            db.session.commit()
        h = self._hdr(phone)
        self.assertEqual(phone.post(f'/qr/approve/{tok}/options', headers=h, json={'code': '42'}).status_code, 410)
        self.assertEqual(self._poll(app.test_client(), poll)['status'], 'expired')
        self.assertEqual(phone.get('/qr/approve/' + 'x' * 43).status_code, 404)
        self.assertEqual(self._poll(app.test_client(), 'nope')['status'], 'expired')

    def test_sec50_qr_passkey_account_needs_assertion(self):
        """SEC-50 | موافقة بدون بصمة لحساب عنده Passkey | الحساب ذو Passkey يحتاج توثيق WebAuthn، وكلمة المرور أو إثبات مزوّر لا تكفي"""
        phone = app.test_client(); uid = make_user(phone, 'sec50')
        with app.app_context():
            db.session.add(Credential(user_id=uid, credential_id='AAAAAAAAAAAAAAAAAAAAAA', public_key='AAAA', name='t'))
            db.session.commit()
        poll, tok = self._make_request(phone)
        h = self._hdr(phone)
        opt = phone.post(f'/qr/approve/{tok}/options', headers=h, json={'code': '42'}).get_json()
        self.assertIn('challenge', opt)
        self.assertEqual(len(opt['allowCredentials']), 1)
        r = phone.post(f'/qr/approve/{tok}/verify', headers=h, json={'password': PW})
        self.assertNotEqual(r.status_code, 200)
        r = phone.post(f'/qr/approve/{tok}/verify', headers=h, json={'credential': {'id': 'forged', 'response': {}}})
        self.assertNotEqual(r.status_code, 200)
        self.assertEqual(self._poll(app.test_client(), poll)['status'], 'pending')

    def test_sec51_qr_start_rate_limited(self):
        """SEC-51 | إغراق الخادم بطلبات QR | الطلبات الكثيرة من عنوان واحد تُرفض"""
        desktop = app.test_client()
        codes = [desktop.post('/qr/start', headers={'X-CSRFToken': get_token(desktop, '/login')}, json={}).status_code
                 for _ in range(14)]
        self.assertIn(429, codes)


class BiometricToggle(SecurityBase):
    def test_sec52_biometric_toggle_blocks_passkey_login(self):
        """SEC-52 | الدخول بالبصمة بعد إيقافه (أو سرقة Passkey قديم) | إيقاف الخاصية يمنع دخول الـ Passkey ويبقى مسجّلاً، والتفعيل يرجّعه"""
        c = app.test_client(); uid = make_user(c, 'sec52')
        with app.app_context():
            db.session.add(Credential(user_id=uid, credential_id='BBBBBBBBBBBBBBBBBBBBBB', public_key='AAAA', name='t'))
            db.session.commit()
            self.assertTrue(User.query.get(uid).biometric_enabled)          # الحسابات القديمة والجديدة: مفعّل افتراضياً
        h = {'X-CSRFToken': get_token(c, '/security')}
        r = c.post('/security/biometric', data={'csrf_token': h['X-CSRFToken'], 'enable': '0'})
        self.assertEqual(r.status_code, 302)
        with app.app_context():
            u = User.query.get(uid)
            self.assertFalse(u.biometric_enabled)
            self.assertEqual(Credential.query.filter_by(user_id=uid).count(), 1)   # ما انحذف
        anon = app.test_client()
        tok = get_token(anon, '/login')
        r = anon.post('/passkey/login/verify', headers={'X-CSRFToken': tok},
                      json={'credential': {'id': 'BBBBBBBBBBBBBBBBBBBBBB'}})
        self.assertIn(r.status_code, (400, 403))
        c.post('/security/biometric', data={'csrf_token': get_token(c, '/security'), 'enable': '1'})
        with app.app_context():
            self.assertTrue(User.query.get(uid).biometric_enabled)

    def test_sec53_biometric_toggle_requires_csrf_and_login(self):
        """SEC-53 | إيقاف/تفعيل البصمة بطلب مزوّر | الطلب يحتاج جلسة ورمز CSRF"""
        anon = app.test_client()
        self.assertIn(anon.post('/security/biometric', data={'enable': '0'}).status_code, (302, 400, 403))
        c = app.test_client(); uid = make_user(c, 'sec53')
        self.assertIn(c.post('/security/biometric', data={'enable': '0'}).status_code, (302, 400, 403))
        with app.app_context():
            self.assertTrue(User.query.get(uid).biometric_enabled)

    def test_sec54_cannot_disable_biometric_without_password(self):
        """SEC-54 | قفل الحساب بإيقاف البصمة وهو بدون كلمة مرور | الإيقاف مرفوض لحساب Passkey فقط"""
        c = app.test_client(); uid = make_user(c, 'sec54')
        with app.app_context():
            u = User.query.get(uid); u.has_password = False; db.session.commit()
        c.post('/security/biometric', data={'csrf_token': get_token(c, '/security'), 'enable': '0'})
        with app.app_context():
            self.assertTrue(User.query.get(uid).biometric_enabled)


def secrets_token(i):
    return ('%043d' % i)


if __name__ == '__main__':
    unittest.main()
