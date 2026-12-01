import os
import re
import sys
import tempfile
import unittest
from unittest import mock

# بيانات الاختبار بمجلد مؤقت حتى ما نلمس قاعدة بياناتك الحقيقية أبداً
TMP = tempfile.mkdtemp(prefix='pm_test_')
os.environ['PM_DATA_DIR'] = TMP
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
from database import Password, db  # noqa: E402
from security import RateLimiter  # noqa: E402

app = app_module.app
app.config['TESTING'] = True


def get_token(client, path='/login'):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)


def contact_for(username):
    """إيميل ورقم هاتف فريدان لكل اسم مستخدم بالاختبارات."""
    import hashlib
    n = int(hashlib.sha256(username.lower().encode()).hexdigest(), 16) % 10**9
    return dict(email=f'{username.lower()}@example.com', phone=f'+9647{n:09d}')


def signup(client, username, password='StrongPass#123'):
    token = get_token(client, '/signup')
    return client.post('/signup', data=dict(username=username, password=password,
                                            confirm_password=password, csrf_token=token, **contact_for(username)))


def login(client, username, password='StrongPass#123'):
    token = get_token(client, '/login')
    return client.post('/login', data=dict(username=username, password=password, csrf_token=token))


def make_user(client, username):
    signup(client, username)
    login(client, username)
    with app.app_context():
        from database import User
        return User.query.filter_by(username=username).first().id


class AppTests(unittest.TestCase):
    def setUp(self):
        app_module.login_limiter = RateLimiter(5, 300)
        app_module.signup_limiter = RateLimiter(50, 3600)
        app_module.breach_limiter = RateLimiter(30, 60)
        self.client = app.test_client()

    def add_entry(self, client, name='Gmail', user='me@x.com', pw='Secret!Pass1'):
        token = get_token(client, '/add-password')
        return client.post('/add-password', data=dict(site_name=name, site_username=user, password=pw,
                                                      category='بريد إلكتروني', csrf_token=token))

    # ---------- المصادقة ----------
    def test_pages_load(self):
        for path in ['/', '/login', '/signup']:
            self.assertEqual(self.client.get(path).status_code, 200, path)
        self.assertEqual(self.client.get('/nope').status_code, 404)

    def test_vault_requires_login(self):
        for path in ['/vault', '/add-password', '/activity']:
            r = self.client.get(path)
            self.assertEqual(r.status_code, 302, path)
            self.assertIn('/login', r.headers['Location'])

    def test_signup_validation(self):
        self.assertEqual(signup(self.client, 'ab').status_code, 400)
        self.assertEqual(signup(self.client, 'validuser1', 'short').status_code, 400)
        token = get_token(self.client, '/signup')
        r = self.client.post('/signup', data=dict(username='validuser2', password='LongEnough1!',
                                                  confirm_password='different', csrf_token=token,
                                                  **contact_for('validuser2')))
        self.assertEqual(r.status_code, 400)

    def test_duplicate_username(self):
        self.assertEqual(signup(self.client, 'dupuser').status_code, 302)
        self.assertEqual(signup(self.client, 'DupUser').status_code, 400)

    def test_login_logout_flow(self):
        signup(self.client, 'flowuser')
        self.assertEqual(login(self.client, 'flowuser', 'wrong-password').status_code, 401)
        r = login(self.client, 'flowuser')
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.client.get('/vault').status_code, 200)
        token = get_token(self.client, '/vault')
        self.client.post('/logout', data=dict(csrf_token=token))
        self.assertEqual(self.client.get('/vault').status_code, 302)

    def test_master_password_stored_as_bcrypt(self):
        signup(self.client, 'hashuser')
        with app.app_context():
            from database import User
            u = User.query.filter_by(username='hashuser').first()
            self.assertTrue(u.master_password_hash.startswith('$2'))
            self.assertNotIn('StrongPass', u.master_password_hash)

    def test_login_rate_limit(self):
        signup(self.client, 'limituser')
        for _ in range(5):
            self.assertEqual(login(self.client, 'limituser', 'bad').status_code, 401)
        self.assertEqual(login(self.client, 'limituser', 'bad').status_code, 429)
        # حتى كلمة المرور الصحيحة محظورة مؤقتاً
        self.assertEqual(login(self.client, 'limituser').status_code, 429)

    # ---------- CSRF ----------
    def test_csrf_blocks_post_without_token(self):
        make_user(self.client, 'csrfuser')
        r = self.client.post('/add-password', data=dict(site_name='x', site_username='y', password='z'))
        self.assertEqual(r.status_code, 302)
        with app.app_context():
            self.assertEqual(Password.query.filter_by(site_name="x").count(), 0)

    # ---------- الخزنة ----------
    def test_add_encrypts_and_reveal_works(self):
        make_user(self.client, 'vaultuser')
        self.assertEqual(self.add_entry(self.client).status_code, 302)
        with app.app_context():
            entry = Password.query.filter_by(site_name='Gmail').order_by(Password.id.desc()).first()
            self.assertNotIn('Secret!Pass1', entry.encrypted_password)
            entry_id = entry.id
        html = self.client.get('/vault').get_data(as_text=True)
        self.assertIn('Gmail', html)
        self.assertNotIn('Secret!Pass1', html)  # كلمة المرور ما تنكتب بالصفحة
        token = get_token(self.client, '/vault')
        r = self.client.post(f'/reveal/{entry_id}', headers={'X-CSRFToken': token})
        self.assertEqual(r.get_json()['password'], 'Secret!Pass1')

    def test_edit_keeps_password_when_blank(self):
        make_user(self.client, 'edituser')
        self.add_entry(self.client)
        with app.app_context():
            entry_id = Password.query.order_by(Password.id.desc()).first().id
        token = get_token(self.client, f'/edit-password/{entry_id}')
        r = self.client.post(f'/edit-password/{entry_id}', data=dict(
            site_name='Gmail2', site_username='new@x.com', password='', category='عمل', csrf_token=token))
        self.assertEqual(r.status_code, 302)
        token = get_token(self.client, '/vault')
        pw = self.client.post(f'/reveal/{entry_id}', headers={'X-CSRFToken': token}).get_json()['password']
        self.assertEqual(pw, 'Secret!Pass1')
        with app.app_context():
            self.assertEqual(db.session.get(Password, entry_id).site_name, 'Gmail2')

    def test_edit_changes_password(self):
        make_user(self.client, 'edituser2')
        self.add_entry(self.client)
        with app.app_context():
            entry_id = Password.query.order_by(Password.id.desc()).first().id
        token = get_token(self.client, f'/edit-password/{entry_id}')
        self.client.post(f'/edit-password/{entry_id}', data=dict(
            site_name='Gmail', site_username='me@x.com', password='NewOne!999', category='عام', csrf_token=token))
        token = get_token(self.client, '/vault')
        pw = self.client.post(f'/reveal/{entry_id}', headers={'X-CSRFToken': token}).get_json()['password']
        self.assertEqual(pw, 'NewOne!999')

    def test_delete(self):
        make_user(self.client, 'deluser')
        self.add_entry(self.client)
        with app.app_context():
            entry_id = Password.query.order_by(Password.id.desc()).first().id
        token = get_token(self.client, '/vault')
        self.assertEqual(self.client.post(f'/delete-password/{entry_id}', data=dict(csrf_token=token)).status_code, 302)
        with app.app_context():
            self.assertIsNone(db.session.get(Password, entry_id))

    def test_users_cannot_touch_each_others_entries(self):
        a = app.test_client()
        make_user(a, 'owner_a')
        self.add_entry(a, name='SecretSite')
        with app.app_context():
            entry_id = Password.query.filter_by(site_name='SecretSite').first().id
        b = app.test_client()
        make_user(b, 'intruder_b')
        token = get_token(b, '/vault')
        self.assertEqual(b.post(f'/reveal/{entry_id}', headers={'X-CSRFToken': token}).status_code, 404)
        self.assertEqual(b.post(f'/delete-password/{entry_id}', data=dict(csrf_token=token)).status_code, 404)
        self.assertEqual(b.get(f'/edit-password/{entry_id}').status_code, 404)
        self.assertEqual(b.post(f'/check-breach/{entry_id}', headers={'X-CSRFToken': token}).status_code, 404)
        self.assertNotIn('SecretSite', b.get('/vault').get_data(as_text=True))

    def test_add_validation(self):
        make_user(self.client, 'valuser')
        token = get_token(self.client, '/add-password')
        r = self.client.post('/add-password', data=dict(site_name='', site_username='u', password='p',
                                                        category='عام', csrf_token=token))
        self.assertEqual(r.status_code, 400)

    # ---------- فحص التسريب ----------
    def test_breach_check_results(self):
        make_user(self.client, 'breachuser')
        self.add_entry(self.client)
        with app.app_context():
            entry_id = Password.query.order_by(Password.id.desc()).first().id
        token = get_token(self.client, '/vault')
        for value, status in [(0, 'safe'), (1234, 'leaked'), (None, 'error')]:
            with mock.patch.object(app_module, 'check_password_breach', return_value=value):
                r = self.client.post(f'/check-breach/{entry_id}', headers={'X-CSRFToken': token})
                self.assertEqual(r.get_json()['status'], status)

    def test_breach_k_anonymity(self):
        import breach
        seen = {}

        class FakeResp:
            text = '0018A45C4D1DEF81644B54AB7F969B88D65:3\r\nAAAAA:1'

            def raise_for_status(self):
                pass

        def fake_get(url, **kw):
            seen['url'] = url
            return FakeResp()

        with mock.patch.object(breach.requests, 'get', fake_get):
            breach.check_password_breach('P@ssw0rd')
        # فقط 5 حروف تنرسل
        self.assertRegex(seen['url'], r'/range/[0-9A-F]{5}$')

    # ---------- النشاط والترويسات ----------
    def test_activity_log(self):
        make_user(self.client, 'actuser')
        self.add_entry(self.client)
        html = self.client.get('/activity').get_data(as_text=True)
        self.assertIn('تسجيل دخول', html)
        self.assertIn('إضافة كلمة مرور', html)

    def test_security_headers(self):
        r = self.client.get('/login')
        self.assertIn("default-src 'self'", r.headers['Content-Security-Policy'])
        self.assertEqual(r.headers['X-Frame-Options'], 'DENY')
        self.assertEqual(r.headers['Cache-Control'], 'no-store')

    def test_session_cookie_flags(self):
        signup(self.client, 'cookieuser')
        r = login(self.client, 'cookieuser')
        cookie = r.headers.get('Set-Cookie', '')
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Lax', cookie)

    def test_no_inline_scripts_or_styles(self):
        make_user(self.client, 'inlineuser')
        self.add_entry(self.client)
        for path in ['/', '/login', '/signup', '/vault', '/add-password', '/activity']:
            html = self.client.get(path).get_data(as_text=True)
            self.assertNotRegex(html, r'<script(?![^>]*\bsrc=)', path)
            self.assertNotRegex(html, r'\sstyle="', path)
            self.assertNotRegex(html, r'\son(click|submit|change)=', path)


class RateLimiterTests(unittest.TestCase):
    def test_blocks_and_resets(self):
        rl = RateLimiter(2, 60)
        rl.record('k'); self.assertFalse(rl.is_blocked('k'))
        rl.record('k'); self.assertTrue(rl.is_blocked('k'))
        self.assertGreater(rl.retry_after('k'), 0)
        rl.reset('k'); self.assertFalse(rl.is_blocked('k'))


class EncryptionTests(unittest.TestCase):
    def test_roundtrip_and_unicode(self):
        from encryption import decrypt_password, encrypt_password, safe_decrypt
        for text in ['abc', 'كلمة سر 123 !@#', 'x' * 400]:
            self.assertEqual(decrypt_password(encrypt_password(text)), text)
        self.assertIsNone(safe_decrypt('not-a-valid-token'))


class SchemaUpgradeTests(unittest.TestCase):
    def test_old_database_gets_missing_columns(self):
        from sqlalchemy import inspect, text
        with app.app_context():
            with db.engine.begin() as conn:
                conn.execute(text('DROP TABLE IF EXISTS activity_log'))
                conn.execute(text('DROP TABLE IF EXISTS password'))
                conn.execute(text('CREATE TABLE password (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, '
                                  'site_name VARCHAR(120) NOT NULL, site_username VARCHAR(120) NOT NULL, '
                                  'encrypted_password TEXT NOT NULL)'))
            app_module.ensure_schema()
            cols = {c['name'] for c in inspect(db.engine).get_columns('password')}
            self.assertTrue({'category', 'created_at', 'updated_at'} <= cols)
            self.assertIn('activity_log', inspect(db.engine).get_table_names())


class PasskeyTests(unittest.TestCase):
    """الدخول بدون كلمة مرور. المصافحة الكاملة مع المصادق تُختبر بمتصفح حقيقي (انظر README)."""

    def setUp(self):
        import passkeys
        passkeys.recovery_limiter = RateLimiter(5, 300)
        passkeys.passkey_limiter = RateLimiter(20, 300)
        app_module.signup_limiter = RateLimiter(50, 3600)
        self.passkeys = passkeys
        self.client = app.test_client()

    def post_json(self, client, path, body=None, token=None):
        token = token or get_token(client, '/login')
        return client.post(path, json=body or {}, headers={'X-CSRFToken': token})

    def make_passwordless_user(self, username):
        from database import Credential, User
        with app.app_context():
            user = User(username=username, master_password_hash=app_module.hash_master('random-unused-secret'),
                        has_password=False)
            db.session.add(user)
            db.session.flush()
            db.session.add(Credential(user_id=user.id, credential_id=f'cred-{username}', public_key='AAAA',
                                      sign_count=0, name='Passkey 1'))
            codes = app_module.passkey_tools.issue_recovery_codes(user)
            db.session.commit()
            return codes

    def recover(self, client, username, code):
        token = get_token(client, '/recover')
        return client.post('/recover', data=dict(username=username, code=code, csrf_token=token))

    # ---------- خيارات WebAuthn ----------
    def test_login_options_are_discoverable_and_require_uv(self):
        r = self.post_json(self.client, '/passkey/login/options')
        data = r.get_json()
        self.assertEqual(r.status_code, 200)
        self.assertEqual(data['rpId'], 'localhost')
        self.assertEqual(data['userVerification'], 'required')
        self.assertFalse(data.get('allowCredentials'))
        self.assertGreaterEqual(len(data['challenge']), 32)

    def test_signup_options_validate_username(self):
        bad = self.post_json(self.client, '/passkey/signup/options', {'username': 'a b'})
        self.assertEqual(bad.status_code, 400)
        ok = self.post_json(self.client, '/passkey/signup/options', {'username': 'pk_new_user', **contact_for('pk_new_user')})
        data = ok.get_json()
        self.assertEqual(data['rp']['id'], 'localhost')
        self.assertEqual(data['authenticatorSelection']['residentKey'], 'required')
        self.assertEqual(data['authenticatorSelection']['userVerification'], 'required')

    def test_signup_options_reject_taken_username(self):
        signup(self.client, 'takenuser')
        r = self.post_json(self.client, '/passkey/signup/options', {'username': 'TakenUser', **contact_for('TakenUser2')})
        self.assertEqual(r.status_code, 400)

    def test_passkey_posts_need_csrf(self):
        r = self.client.post('/passkey/login/options', json={})
        self.assertEqual(r.status_code, 400)

    def test_garbage_credentials_are_rejected(self):
        self.post_json(self.client, '/passkey/login/options')
        r = self.post_json(self.client, '/passkey/login/verify', {'credential': {'id': 'nope'}})
        self.assertIn(r.status_code, (400, 401))
        self.assertEqual(self.client.get('/vault').status_code, 302)  # ما انفتحت جلسة
        r = self.post_json(self.client, '/passkey/signup/verify', {'credential': {'id': 'x'}})
        self.assertEqual(r.status_code, 400)

    def test_passkey_login_rate_limit(self):
        self.passkeys.passkey_limiter = RateLimiter(2, 300)
        for _ in range(2):
            self.post_json(self.client, '/passkey/login/options')
            self.post_json(self.client, '/passkey/login/verify', {'credential': {'id': 'nope'}})
        r = self.post_json(self.client, '/passkey/login/options')
        self.assertEqual(r.status_code, 429)

    # ---------- الصفحات والحماية ----------
    def test_security_page_requires_login(self):
        self.assertEqual(self.client.get('/security').status_code, 302)
        for path in ['/passkey/add/options', '/recovery/regenerate']:
            r = self.post_json(self.client, path)
            self.assertEqual(r.status_code, 401, path)

    def test_login_and_signup_pages_offer_passkeys(self):
        for path in ['/login', '/signup']:
            html = self.client.get(path).get_data(as_text=True)
            self.assertIn('Passkey', html)
        self.assertEqual(self.client.get('/recover').status_code, 200)

    def test_127_redirects_to_localhost(self):
        r = self.client.get('/login?x=1', base_url='http://127.0.0.1:5000')
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers['Location'], 'http://localhost:5000/login?x=1')

    # ---------- رموز الاسترجاع ----------
    def test_recovery_code_works_once(self):
        codes = self.make_passwordless_user('recoveruser')
        self.assertEqual(len(codes), 8)
        r = self.recover(self.client, 'recoveruser', codes[0].lower())  # حالة الأحرف لا تهم
        self.assertEqual(r.status_code, 302)
        self.assertIn('/security', r.headers['Location'])
        self.assertEqual(self.client.get('/security').status_code, 200)
        token = get_token(self.client, '/security')
        self.client.post('/logout', data=dict(csrf_token=token))
        again = self.recover(self.client, 'recoveruser', codes[0])
        self.assertEqual(again.status_code, 401)
        other = self.recover(self.client, 'recoveruser', codes[1])
        self.assertEqual(other.status_code, 302)

    def test_recovery_codes_are_not_stored_in_plain_text(self):
        from database import RecoveryCode, User
        codes = self.make_passwordless_user('hashedcodes')
        with app.app_context():
            user = User.query.filter_by(username='hashedcodes').first()
            stored = [c.code_hash for c in RecoveryCode.query.filter_by(user_id=user.id).all()]
        self.assertEqual(len(stored), 8)
        for code in codes:
            self.assertNotIn(code.replace('-', ''), ' '.join(stored))

    def test_recovery_rate_limit(self):
        codes = self.make_passwordless_user('limitrecover')
        for _ in range(5):
            self.assertEqual(self.recover(self.client, 'limitrecover', 'WRONG-CODE1').status_code, 401)
        self.assertEqual(self.recover(self.client, 'limitrecover', codes[0]).status_code, 429)

    def test_regenerate_invalidates_old_codes(self):
        codes = self.make_passwordless_user('regenuser')
        self.recover(self.client, 'regenuser', codes[0])
        token = get_token(self.client, '/security')
        new = self.client.post('/recovery/regenerate', json={}, headers={'X-CSRFToken': token}).get_json()
        self.assertEqual(len(new['recovery_codes']), 8)
        self.client.post('/logout', data=dict(csrf_token=token))
        self.assertEqual(self.recover(self.client, 'regenuser', codes[1]).status_code, 401)
        self.assertEqual(self.recover(self.client, 'regenuser', new['recovery_codes'][0]).status_code, 302)

    def test_passwordless_account_cannot_use_password_login(self):
        self.make_passwordless_user('nopass')
        for guess in ['random-unused-secret', '', 'password']:
            self.assertEqual(login(self.client, 'nopass', guess).status_code, 401)

    def test_cannot_delete_last_passkey_of_passwordless_account(self):
        from database import Credential, User
        codes = self.make_passwordless_user('lastkey')
        self.recover(self.client, 'lastkey', codes[0])
        with app.app_context():
            cred_pk = Credential.query.filter_by(credential_id='cred-lastkey').first().id
        token = get_token(self.client, '/security')
        r = self.client.post(f'/passkey/delete/{cred_pk}', data=dict(csrf_token=token))
        self.assertEqual(r.status_code, 302)
        with app.app_context():
            self.assertIsNotNone(Credential.query.filter_by(credential_id='cred-lastkey').first())

    def test_password_account_can_delete_its_passkey(self):
        from database import Credential, User
        make_user(self.client, 'pwdwithkey')
        with app.app_context():
            user = User.query.filter_by(username='pwdwithkey').first()
            db.session.add(Credential(user_id=user.id, credential_id='cred-pwdwithkey', public_key='AAAA'))
            db.session.commit()
            cred_pk = Credential.query.filter_by(credential_id='cred-pwdwithkey').first().id
        token = get_token(self.client, '/security')
        self.client.post(f'/passkey/delete/{cred_pk}', data=dict(csrf_token=token))
        with app.app_context():
            self.assertIsNone(Credential.query.filter_by(credential_id='cred-pwdwithkey').first())

    def test_users_cannot_delete_each_others_passkeys(self):
        from database import Credential
        self.make_passwordless_user('victimkey')
        with app.app_context():
            cred_pk = Credential.query.filter_by(credential_id='cred-victimkey').first().id
        other = app.test_client()
        make_user(other, 'attackerkey')
        token = get_token(other, '/security')
        self.assertEqual(other.post(f'/passkey/delete/{cred_pk}', data=dict(csrf_token=token)).status_code, 404)

    def test_old_database_gets_new_columns_and_tables(self):
        from sqlalchemy import inspect, text
        with app.app_context():
            with db.engine.begin() as conn:
                conn.execute(text('DROP TABLE IF EXISTS credential'))
                conn.execute(text('DROP TABLE IF EXISTS recovery_code'))
            app_module.ensure_schema()
            tables = inspect(db.engine).get_table_names()
            self.assertIn('credential', tables)
            self.assertIn('recovery_code', tables)
            cols = {c['name'] for c in inspect(db.engine).get_columns('user')}
            self.assertIn('has_password', cols)


class HealthAndDeviceTests(unittest.TestCase):
    def setUp(self):
        app_module.login_limiter = RateLimiter(50, 300)
        app_module.signup_limiter = RateLimiter(50, 3600)
        self.client = app.test_client()

    def add(self, client, name, pw):
        token = get_token(client, '/add-password')
        client.post('/add-password', data=dict(site_name=name, site_username='u', password=pw,
                                               category='عام', csrf_token=token))

    def test_strength_levels_match_expectations(self):
        from health import strength_level
        self.assertLessEqual(strength_level('password'), 1)
        self.assertLessEqual(strength_level('abc'), 1)
        self.assertGreaterEqual(strength_level('Tr0ub4dor&3-Horse!Battery'), 3)

    def test_health_page_flags_weak_reused_and_old(self):
        from datetime import timedelta
        c = app.test_client()
        make_user(c, 'healthy1')
        self.add(c, 'SiteWeak', 'password1')
        self.add(c, 'SiteA', 'Same!Pass#2026x')
        self.add(c, 'SiteB', 'Same!Pass#2026x')
        self.add(c, 'SiteOld', 'Unique!Strong#99zz')
        with app.app_context():
            old = Password.query.filter_by(site_name='SiteOld').first()
            old.updated_at = old.updated_at - timedelta(days=400)
            db.session.commit()
        from health import analyze
        from datetime import datetime
        with app.app_context():
            from database import User
            uid = User.query.filter_by(username='healthy1').first().id
            report = analyze(Password.query.filter_by(user_id=uid).all(), app_module.safe_decrypt, datetime.utcnow())
        by = {r['entry'].site_name: r for r in report['rows']}
        self.assertIn('weak', by['SiteWeak']['issues'])
        self.assertIn('reused', by['SiteA']['issues'])
        self.assertEqual(by['SiteA']['mates'], ['SiteB'])
        self.assertIn('old', by['SiteOld']['issues'])
        self.assertEqual(by['SiteOld']['issues'], ['old'])
        self.assertLess(report['score'], 100)
        html = c.get('/health').get_data(as_text=True)
        self.assertIn('SiteWeak', html)
        self.assertIn('مكررة مع', html)

    def test_health_requires_login_and_empty_vault_ok(self):
        self.assertEqual(app.test_client().get('/health').status_code, 302)
        c = app.test_client()
        make_user(c, 'healthy2')
        self.assertEqual(c.get('/health').status_code, 200)

    def test_device_label(self):
        with app.test_request_context():
            self.assertEqual(app_module.device_label(
                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120 Safari/537 Edg/120'), 'Edge · Windows')
            self.assertEqual(app_module.device_label(
                'Mozilla/5.0 (iPhone; CPU iPhone OS 17) Safari/604'), 'Safari · iPhone')

    def test_new_device_alert(self):
        win = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0) Chrome/120 Safari/537'}
        phone = {'User-Agent': 'Mozilla/5.0 (Linux; Android 14) Chrome/120 Mobile Safari/537'}
        c = app.test_client()
        token = get_token(c, '/signup')
        c.post('/signup', data=dict(username='devuser', password='StrongPass#123', **contact_for('devuser'),
                                    confirm_password='StrongPass#123', csrf_token=token), headers=win)
        token = get_token(c, '/login')
        c.post('/login', data=dict(username='devuser', password='StrongPass#123', csrf_token=token), headers=win)
        # أول دخول وكل الدخولات من نفس الجهاز: بدون تنبيه
        self.assertNotIn('تنبيه: تم الدخول', c.get('/vault', headers=win).get_data(as_text=True))
        from database import ActivityLog
        with app.app_context():
            self.assertEqual(ActivityLog.query.filter_by(action='new_device').count(), 0)
        # دخول من جهاز مختلف: تنبيه
        c2 = app.test_client()
        token = get_token(c2, '/login')
        c2.post('/login', data=dict(username='devuser', password='StrongPass#123', csrf_token=token), headers=phone)
        html = c2.get('/vault', headers=phone).get_data(as_text=True)
        self.assertIn('جهاز جديد', html)
        self.assertIn('Chrome · Android', html)
        # التنبيه يظهر مرة وحدة
        self.assertNotIn('تنبيه: تم الدخول', c2.get('/vault', headers=phone).get_data(as_text=True))
        # الجهاز صار معروفاً
        c3 = app.test_client()
        token = get_token(c3, '/login')
        c3.post('/login', data=dict(username='devuser', password='StrongPass#123', csrf_token=token), headers=phone)
        self.assertNotIn('تنبيه: تم الدخول', c3.get('/vault', headers=phone).get_data(as_text=True))

    def test_back_button_shown_except_on_home(self):
        c = app.test_client()
        self.assertNotIn('id="back-btn"', c.get('/').get_data(as_text=True))
        self.assertIn('id="back-btn"', c.get('/login').get_data(as_text=True))

    def test_pwa_manifest_and_icons(self):
        c = app.test_client()
        r = c.get('/manifest.webmanifest')
        self.assertEqual(r.status_code, 200)
        self.assertIn('manifest+json', r.mimetype)
        data = r.get_json()
        self.assertEqual(data['display'], 'standalone')
        for icon in data['icons']:
            self.assertEqual(c.get(icon['src']).status_code, 200, icon['src'])
        self.assertIn('rel="manifest"', c.get('/login').get_data(as_text=True))

    def test_dark_mode_assets_present(self):
        html = app.test_client().get('/').get_data(as_text=True)
        self.assertIn('theme-toggle', html)
        self.assertIn('js/theme.js', html)
        self.assertIn('[data-theme="dark"]', app.test_client().get('/static/css/style.css').get_data(as_text=True))


class TotpBackupTests(unittest.TestCase):
    SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'

    def setUp(self):
        app_module.login_limiter = RateLimiter(50, 300)
        app_module.signup_limiter = RateLimiter(50, 3600)

    def test_rfc6238_vectors(self):
        import totp
        self.assertEqual(totp.code_at(self.SECRET, 59, 8), '94287082')
        self.assertEqual(totp.code_at(self.SECRET, 1111111109, 8), '07081804')
        self.assertIsNone(totp.clean_secret('short'))
        self.assertIsNone(totp.clean_secret('1' * 20))
        self.assertEqual(totp.parse_otpauth('otpauth://totp/Ex:a@x.com?secret=JBSWY3DPEHPK3PXP')['issuer'], 'Ex')
        self.assertIsNone(totp.parse_otpauth('http://evil'))

    def test_totp_add_code_delete_and_isolation(self):
        from database import TotpItem
        c = app.test_client()
        make_user(c, 'totpuser')
        token = get_token(c, '/totp')
        c.post('/totp/add', data=dict(issuer='GitHub', account='me', secret=self.SECRET, csrf_token=token))
        with app.app_context():
            item = TotpItem.query.filter_by(issuer='GitHub').first()
            self.assertNotIn(self.SECRET, item.encrypted_secret)
            item_id = item.id
        r = c.post(f'/totp/{item_id}/code', headers={'X-CSRFToken': token})
        self.assertTrue(r.get_json()['ok'])
        self.assertEqual(len(r.get_json()['code']), 6)
        other = app.test_client()
        make_user(other, 'totpother')
        t2 = get_token(other, '/totp')
        self.assertEqual(other.post(f'/totp/{item_id}/code', headers={'X-CSRFToken': t2}).status_code, 404)
        c.post(f'/totp/{item_id}/delete', data=dict(csrf_token=token))
        with app.app_context():
            self.assertIsNone(db.session.get(TotpItem, item_id))

    def test_backup_roundtrip_wrong_password_and_dedupe(self):
        import io
        c = app.test_client()
        make_user(c, 'backupuser')
        token = get_token(c, '/add-password')
        c.post('/add-password', data=dict(site_name='Mail', site_username='u', password='Sec!ret#Pass9',
                                          category='عام', csrf_token=token))
        c.post('/totp/add', data=dict(issuer='Svc', secret=self.SECRET, csrf_token=token))
        r = c.post('/backup/export', data=dict(backup_password='short', csrf_token=token))
        self.assertEqual(r.status_code, 302)
        r = c.post('/backup/export', data=dict(backup_password='long-backup-pass', csrf_token=token))
        self.assertEqual(r.status_code, 200)
        blob = r.get_data()
        self.assertNotIn(b'Sec!ret#Pass9', blob)
        self.assertNotIn(b'Mail', blob)
        # كلمة سر خاطئة
        bad = c.post('/backup/import', data=dict(backup_password='wrong-wrong-wrong', csrf_token=token,
                     file=(io.BytesIO(blob), 'b.pmbackup')), content_type='multipart/form-data', follow_redirects=True)
        self.assertIn('غير صحيحة', bad.get_data(as_text=True))
        # استيراد لنفس الحساب: كله مكرر
        ok = c.post('/backup/import', data=dict(backup_password='long-backup-pass', csrf_token=token,
                    file=(io.BytesIO(blob), 'b.pmbackup')), content_type='multipart/form-data', follow_redirects=True)
        self.assertIn('0 كلمة مرور و0 رمز TOTP', ok.get_data(as_text=True))
        # استيراد لحساب جديد
        d = app.test_client()
        make_user(d, 'backupnew')
        t = get_token(d, '/backup')
        ok = d.post('/backup/import', data=dict(backup_password='long-backup-pass', csrf_token=t,
                    file=(io.BytesIO(blob), 'b.pmbackup')), content_type='multipart/form-data', follow_redirects=True)
        self.assertIn('1 كلمة مرور و1 رمز TOTP', ok.get_data(as_text=True))
        self.assertIn('Mail', d.get('/vault').get_data(as_text=True))
        # ملف عشوائي
        junk = d.post('/backup/import', data=dict(backup_password='x' * 12, csrf_token=t,
                      file=(io.BytesIO(b'not json'), 'j.pmbackup')), content_type='multipart/form-data',
                      follow_redirects=True)
        self.assertIn('ليس نسخة احتياطية صالحة', junk.get_data(as_text=True))


class ZeroKnowledgeServerTests(unittest.TestCase):
    BLOB = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo='

    def setUp(self):
        app_module.login_limiter = RateLimiter(50, 300)
        app_module.signup_limiter = RateLimiter(50, 3600)

    def user_with_passkey(self, name):
        from database import Credential, User
        c = app.test_client()
        make_user(c, name)
        with app.app_context():
            uid = User.query.filter_by(username=name).first().id
            db.session.add(Credential(user_id=uid, credential_id=f'cred-{name}-aaaaaaaaaaaa', public_key='pk', name='K'))
            db.session.commit()
        return c, f'cred-{name}-aaaaaaaaaaaa'

    def post(self, c, url, body):
        token = get_token(c, '/zk')
        return c.post(url, json=body, headers={'X-CSRFToken': token})

    def enable(self, c, cred):
        return self.post(c, '/zk/enable', {'prf_salt': self.BLOB, 'passkey_wrap': {'credential_id': cred, 'wrapped': self.BLOB},
                                           'recovery_wrap': self.BLOB})

    def test_enable_once_and_state(self):
        c, cred = self.user_with_passkey('zkone')
        self.assertTrue(self.enable(c, cred).get_json()['ok'])
        self.assertEqual(self.enable(c, cred).status_code, 409)
        st = c.get('/zk/state').get_json()
        self.assertTrue(st['enabled'])
        self.assertEqual(sorted(w['kind'] for w in st['wraps']), ['passkey', 'recovery'])

    def test_enable_rejects_foreign_credential_and_bad_blobs(self):
        c, cred = self.user_with_passkey('zktwo')
        _, other = self.user_with_passkey('zkthree')
        self.assertEqual(self.enable(c, other).get_json()['ok'], False)
        r = self.post(c, '/zk/enable', {'prf_salt': 'x', 'passkey_wrap': {'credential_id': cred, 'wrapped': '<script>'},
                                        'recovery_wrap': self.BLOB})
        self.assertEqual(r.status_code, 400)

    def test_entries_isolation_and_requires_login(self):
        a, cred = self.user_with_passkey('zkfour')
        self.enable(a, cred)
        eid = self.post(a, '/zk/entry', {'ct': self.BLOB}).get_json()['id']
        b, credb = self.user_with_passkey('zkfive')
        self.enable(b, credb)
        self.assertEqual(self.post(b, f'/zk/entry/{eid}/update', {'ct': self.BLOB}).status_code, 404)
        self.assertEqual(self.post(b, f'/zk/entry/{eid}/delete', {}).status_code, 404)
        self.assertEqual(b.get('/zk/state').get_json()['entries'], [])
        self.assertEqual(app.test_client().get('/zk/state').status_code, 302)
        self.assertTrue(self.post(a, f'/zk/entry/{eid}/delete', {}).get_json()['ok'])

    def test_cannot_unlink_last_passkey_and_destroy_needs_confirm(self):
        c, cred = self.user_with_passkey('zksix')
        self.enable(c, cred)
        wid = [w['id'] for w in c.get('/zk/state').get_json()['wraps'] if w['kind'] == 'passkey'][0]
        self.assertEqual(self.post(c, f'/zk/wrap/{wid}/delete', {}).status_code, 409)
        self.assertEqual(self.post(c, '/zk/destroy', {'confirm': 'no'}).status_code, 400)
        self.assertTrue(self.post(c, '/zk/destroy', {'confirm': 'DELETE'}).get_json()['ok'])
        self.assertFalse(c.get('/zk/state').get_json()['enabled'])

    def test_breach_proxy_validates_prefix(self):
        c, _ = self.user_with_passkey('zkseven')
        self.assertEqual(self.post(c, '/zk/breach/xyz', {}).status_code, 400)
        self.assertEqual(self.post(c, '/zk/breach/ZZZZZ', {}).status_code, 400)


class ContactTests(unittest.TestCase):
    def setUp(self):
        app_module.login_limiter = RateLimiter(50, 300)
        app_module.signup_limiter = RateLimiter(50, 3600)

    def test_normalizers(self):
        from contact import normalize_email, normalize_phone
        self.assertEqual(normalize_email(' Murtadha@Gmail.COM '), 'murtadha@gmail.com')
        for bad in ('', 'a@b', 'no-at.com', 'a b@c.com', 'x@y.z'):
            self.assertIsNone(normalize_email(bad), bad)
        self.assertEqual(normalize_phone('0770 123 4567'), '+9647701234567')
        self.assertEqual(normalize_phone('+964 770-123-4567'), '+9647701234567')
        self.assertEqual(normalize_phone('009647701234567'), '+9647701234567')
        for bad in ('', '123', 'abc', '+0123456789', '07701234'):
            self.assertIsNone(normalize_phone(bad), bad)

    def test_signup_requires_valid_unique_contact(self):
        c = app.test_client()
        token = get_token(c, '/signup')
        base = dict(username='ctuser1', password='StrongPass#123', confirm_password='StrongPass#123', csrf_token=token)
        self.assertEqual(c.post('/signup', data=base).status_code, 400)                      # بدون جهة اتصال
        self.assertEqual(c.post('/signup', data=dict(base, email='bad', phone='07701110001')).status_code, 400)
        self.assertEqual(c.post('/signup', data=dict(base, email='ct1@example.com', phone='123')).status_code, 400)
        ok = c.post('/signup', data=dict(base, email='CT1@example.com', phone='07701110001'))
        self.assertEqual(ok.status_code, 302)
        dup_mail = c.post('/signup', data=dict(base, username='ctuser2', email='ct1@example.com', phone='07701110002'))
        self.assertEqual(dup_mail.status_code, 302)      # لا نكشف وجود الإيميل: التكرار مسموح قبل التوثيق
        dup_phone = c.post('/signup', data=dict(base, username='ctuser3', email='ct3@example.com', phone='+9647701110001'))
        self.assertEqual(dup_phone.status_code, 302)
        from database import User
        with app.app_context():
            u = User.query.filter_by(username='ctuser1').first()
            self.assertEqual((u.email, u.phone), ('ct1@example.com', '+9647701110001'))

    def test_passkey_signup_options_validates_contact(self):
        c = app.test_client()
        token = get_token(c, '/signup')
        h = {'X-CSRFToken': token}
        r = c.post('/passkey/signup/options', json={'username': 'pkcontact'}, headers=h)
        self.assertEqual(r.status_code, 400)
        r = c.post('/passkey/signup/options', json={'username': 'pkcontact', 'email': 'pk@example.com', 'phone': '07702220001'}, headers=h)
        self.assertEqual(r.status_code, 200)

    def test_profile_update_and_conflict(self):
        a = app.test_client(); make_user(a, 'profa')
        b = app.test_client(); make_user(b, 'profb')
        token = get_token(a, '/settings')
        r = a.post('/settings/profile', data=dict(email='new.a@example.com', phone='07703330001', display_name='أبو علي',
                                                  full_name='علي أحمد', city='بغداد', bio='نبذة', csrf_token=token), follow_redirects=True)
        self.assertIn('تم حفظ معلومات الحساب', r.get_data(as_text=True))
        page = a.get('/settings').get_data(as_text=True)
        for needle in ['new.a@example.com', 'أبو علي', 'علي أحمد', 'بغداد']:
            self.assertIn(needle, page)
        self.assertIn('أهلاً أبو علي', a.get('/dashboard').get_data(as_text=True))
        tb = get_token(b, '/settings')
        r = b.post('/settings/profile', data=dict(email='NEW.A@example.com', phone='07703330009', csrf_token=tb), follow_redirects=True)
        self.assertIn('تم حفظ معلومات الحساب', r.get_data(as_text=True))   # لا كشف لوجود الإيميل عند حساب آخر


    def test_tips_page_and_team_credit(self):
        c = app.test_client(); make_user(c, 'tipsuser')
        page = c.get('/tips').get_data(as_text=True)
        for needle in ['تحذيرات', 'نصائح لاستخدام البرنامج', 'كيف تحافظ على كلمات المرور']:
            self.assertIn(needle, page)
        self.assertIn('/tips', c.get('/dashboard').get_data(as_text=True))
        self.assertEqual(app.test_client().get('/tips').status_code, 302)       # بدون تسجيل دخول
        home = app.test_client().get('/').get_data(as_text=True)
        self.assertIn('تطوير فريق VORTEX', home)
        self.assertNotIn('مرتضى', home)
        self.assertNotIn('التقنيات المستخدمة', home)


class AccountPageTests(unittest.TestCase):
    def setUp(self):
        app_module.login_limiter = RateLimiter(50, 300)
        app_module.signup_limiter = RateLimiter(50, 3600)

    @staticmethod
    def png_bytes(size=(300, 200), color=(200, 30, 30)):
        import io
        from PIL import Image
        buf = io.BytesIO()
        Image.new('RGB', size, color).save(buf, 'PNG')
        return buf.getvalue()

    def upload(self, c, data, name='me.png'):
        import io
        token = get_token(c, '/settings')
        return c.post('/settings/avatar', data={'csrf_token': token, 'avatar': (io.BytesIO(data), name)},
                      content_type='multipart/form-data', follow_redirects=True)

    def test_dashboard_requires_login_and_lists_sections(self):
        self.assertEqual(app.test_client().get('/dashboard').status_code, 302)
        c = app.test_client(); make_user(c, 'dashu')
        html = c.get('/dashboard').get_data(as_text=True)
        for needle in ['الخزنة', 'الأدوات', 'الأمان', 'الحساب', 'class="tile"', '/settings']:
            self.assertIn(needle, html)

    def test_avatar_upload_square_png_and_delete(self):
        import io
        from PIL import Image
        c = app.test_client(); uid = make_user(c, 'avau')
        self.assertIn('image/svg+xml', c.get(f'/avatar/{uid}').content_type)   # صورة افتراضية
        r = self.upload(c, self.png_bytes())
        self.assertIn('تم تغيير الصورة', r.get_data(as_text=True))
        r = c.get(f'/avatar/{uid}')
        self.assertEqual(r.content_type, 'image/png')
        self.assertEqual(Image.open(io.BytesIO(r.data)).size, (256, 256))
        token = get_token(c, '/settings')
        c.post('/settings/avatar/delete', data={'csrf_token': token})
        self.assertIn('image/svg+xml', c.get(f'/avatar/{uid}').content_type)

    def test_avatar_rejects_fake_and_big_files(self):
        c = app.test_client(); make_user(c, 'avabad')
        self.assertIn('ليس صورة صالحة', self.upload(c, b'<script>alert(1)</script>', 'x.png').get_data(as_text=True))
        self.assertIn('ليس صورة صالحة', self.upload(c, b'GIF89a-not-really', 'x.gif').get_data(as_text=True))
        self.assertIn('كبيرة', self.upload(c, b'\x89PNG' + b'0' * (2 * 1024 * 1024 + 10)).get_data(as_text=True))

    def test_change_password(self):
        c = app.test_client(); make_user(c, 'pwchg')
        def post(cur, new, conf):
            tok = get_token(c, '/settings')
            return c.post('/settings/password', data=dict(current_password=cur, new_password=new, confirm_password=conf, csrf_token=tok),
                          follow_redirects=True).get_data(as_text=True)
        old = 'StrongPass#123'
        self.assertIn('غير صحيحة', post('wrong-one', 'NewPass#2024x', 'NewPass#2024x'))
        self.assertIn('غير متطابقتين', post(old, 'NewPass#2024x', 'other'))
        self.assertIn('8 أحرف', post(old, 'short', 'short'))
        self.assertIn('نفس القديمة', post(old, old, old))
        self.assertIn('تم تغيير كلمة المرور', post(old, 'NewPass#2024x', 'NewPass#2024x'))
        c.post('/logout', data={'csrf_token': get_token(c, '/settings')})
        d = app.test_client()
        tok = get_token(d, '/login')
        r = d.post('/login', data=dict(username='pwchg', password=old, csrf_token=tok))
        self.assertEqual(r.status_code, 401)   # القديمة ما تدخل
        tok = get_token(d, '/login')
        r = d.post('/login', data=dict(username='pwchg', password='NewPass#2024x', csrf_token=tok))
        self.assertEqual(r.status_code, 302)

    def test_avatar_is_private_per_account(self):
        a = app.test_client(); ua = make_user(a, 'avaa')
        b = app.test_client(); make_user(b, 'avab')
        self.upload(a, self.png_bytes())
        self.assertEqual(b.get(f'/avatar/{ua}').status_code, 404)
        self.assertEqual(app.test_client().get(f'/avatar/{ua}').status_code, 302)


class LanguageTests(unittest.TestCase):
    def setUp(self):
        app_module.login_limiter = RateLimiter(50, 300)
        app_module.signup_limiter = RateLimiter(50, 3600)

    def client(self, lang):
        c = app.test_client()
        if lang:
            c.set_cookie('lang', lang)
        return c

    def test_default_is_arabic_rtl(self):
        html = self.client(None).get('/login').get_data(as_text=True)
        self.assertIn('lang="ar" dir="rtl"', html)
        self.assertIn('تسجيل الدخول', html)

    def test_switch_language_sets_cookie_and_returns_to_page(self):
        c = app.test_client()
        r = c.get('/lang/en', headers={'Referer': 'http://localhost/signup'})
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers['Location'].endswith('/signup'))
        self.assertIn('lang=en', r.headers['Set-Cookie'])
        self.assertEqual(c.get('/lang/xx').status_code, 404)
        # لا نحوّل لموقع خارجي
        r = c.get('/lang/zh', headers={'Referer': 'http://evil.example/steal'})
        self.assertFalse('evil.example' in r.headers['Location'])

    def test_english_and_chinese_pages(self):
        en = self.client('en').get('/login').get_data(as_text=True)
        self.assertIn('lang="en" dir="ltr"', en)
        self.assertIn('Sign in', en)
        self.assertNotRegex(en.split('<main')[1], r'[\u0600-\u06FF]')
        zh = self.client('zh').get('/login').get_data(as_text=True)
        self.assertIn('lang="zh" dir="ltr"', zh)
        self.assertIn('登录', zh)

    def test_messages_and_json_are_translated(self):
        c = self.client('en')
        token = get_token(c, '/login')
        r = c.post('/login', data=dict(username='nobody', password='x' * 10, csrf_token=token))
        self.assertIn('Username or password is incorrect', r.get_data(as_text=True))
        z = self.client('zh')
        tz = get_token(z, '/login')
        r = z.post('/login', data=dict(username='nobody', password='x' * 10, csrf_token=tz))
        self.assertIn('用户名或密码不正确', r.get_data(as_text=True))

    def test_js_is_translated_and_not_cached(self):
        r = self.client('en').get('/static/js/vault.js')
        self.assertEqual(r.headers['Cache-Control'], 'no-store')
        self.assertNotRegex(re.sub(r'//[^\n]*', '', r.get_data(as_text=True)), r'[\u0600-\u06FF]')
        ar = self.client(None).get('/static/js/vault.js').get_data(as_text=True)
        self.assertRegex(ar, r'[\u0600-\u06FF]')

    def test_dictionaries_complete(self):
        import json, os
        keys = json.load(open(os.path.join('i18n_data', '_keys.json'), encoding='utf-8'))
        for code in ('en', 'zh'):
            data = json.load(open(os.path.join('i18n_data', code + '.json'), encoding='utf-8'))
            self.assertEqual(set(keys), set(data), code)
            for k, v in data.items():
                self.assertEqual(k.count('{}'), v.count('{}'), (code, k))


class PhoneVerifyTests(unittest.TestCase):
    def setUp(self):
        app_module.login_limiter = RateLimiter(50, 300)
        app_module.signup_limiter = RateLimiter(50, 3600)
        import phone_verify, whatsapp
        self.sent = []
        self._orig = whatsapp.send_code
        whatsapp.send_code = lambda phone, code: (self.sent.append((phone, code)), ('sent', 'ok'))[1]

    def tearDown(self):
        import whatsapp
        whatsapp.send_code = self._orig

    def send(self, c):
        return c.post('/phone/send', data=dict(csrf_token=get_token(c, '/security')), follow_redirects=True)

    def verify(self, c, code):
        return c.post('/phone/verify', data=dict(code=code, csrf_token=get_token(c, '/security')), follow_redirects=True)

    def test_full_flow_and_hash_only(self):
        from database import PhoneOtp, User
        c = app.test_client(); make_user(c, 'otpuser')
        self.assertIn('أرسلنا رمز التحقق', self.send(c).get_data(as_text=True))
        phone, code = self.sent[-1]
        self.assertEqual(phone, contact_for('otpuser')['phone'])
        with app.app_context():
            uid = User.query.filter_by(username='otpuser').first().id
            row = PhoneOtp.query.filter_by(user_id=uid).first()
            self.assertNotIn(code, row.code_hash)
        self.assertIn('غير صحيح', self.verify(c, '000000' if code != '000000' else '111111').get_data(as_text=True))
        self.assertIn('تم توثيق', self.verify(c, code).get_data(as_text=True))
        with app.app_context():
            self.assertTrue(User.query.filter_by(username='otpuser').first().phone_verified)
            self.assertEqual(PhoneOtp.query.filter_by(user_id=uid).count(), 0)
        self.assertIn('موثّق', c.get('/security').get_data(as_text=True))

    def test_attempt_limit_expiry_and_resend_limit(self):
        from database import PhoneOtp, utc_now
        from datetime import timedelta
        c = app.test_client(); make_user(c, 'otpuser2')
        self.send(c); code = self.sent[-1][1]
        wrong = '000000' if code != '000000' else '111111'
        for _ in range(5):
            self.verify(c, wrong)
        self.assertIn('محاولات كثيرة', self.verify(c, code).get_data(as_text=True))
        self.send(c); code2 = self.sent[-1][1]
        with app.app_context():
            from database import User
            uid = User.query.filter_by(username='otpuser2').first().id
            o = PhoneOtp.query.filter_by(user_id=uid).first(); o.expires_at = utc_now() - timedelta(seconds=1); db.session.commit()
        self.assertIn('منتهي', self.verify(c, code2).get_data(as_text=True))
        self.send(c)
        self.assertIn('الأقصى', self.send(c).get_data(as_text=True))

    def test_changing_phone_resets_verification_and_demo_mode(self):
        from database import User
        import whatsapp
        c = app.test_client(); make_user(c, 'otpuser3')
        self.send(c); self.verify(c, self.sent[-1][1])
        c.post('/profile', data=dict(email='otpuser3@example.com', phone='07705550001', csrf_token=get_token(c, '/security')))
        with app.app_context():
            self.assertFalse(User.query.filter_by(username='otpuser3').first().phone_verified)
        self.assertFalse(whatsapp.configured())
        payload = whatsapp.build_payload('+9647701234567', '123456')
        self.assertEqual(payload['to'], '9647701234567')
        self.assertEqual(payload['template']['components'][0]['parameters'][0]['text'], '123456')


if __name__ == '__main__':
    unittest.main(verbosity=2)
