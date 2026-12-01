"""الخزنة صفر-المعرفة: التشفير وفك التشفير يصيران بالمتصفح فقط بمفتاح مشتق من Passkey (WebAuthn PRF).

السيرفر هنا يخزّن ويرجع نصوصاً مشفّرة ويتحقق من الملكية والحجم فقط.
"""
import re

from flask import jsonify, render_template, request

from breach import fetch_range
from database import Credential, ZkEntry, ZkVault, ZkWrap, db

B64_RE = re.compile(r'^[A-Za-z0-9+/_=-]+$')
MAX_ENTRY_CHARS = 16_000
MAX_ENTRIES = 1000
MAX_WRAP_CHARS = 400


def valid_blob(value, limit):
    return isinstance(value, str) and 16 <= len(value) <= limit and bool(B64_RE.match(value))


def init_zk(app, deps):
    def fail(message, status=400):
        return jsonify(ok=False, error=message), status

    def vault_of(user):
        return ZkVault.query.filter_by(user_id=user.id).first()

    def clean_orphans(user):
        """يحذف أغلفة Passkey المحذوفة من صفحة الأمان."""
        live = {c.credential_id for c in Credential.query.filter_by(user_id=user.id).all()}
        for w in ZkWrap.query.filter_by(user_id=user.id, kind='passkey').all():
            if w.credential_id not in live:
                db.session.delete(w)
        db.session.commit()

    @app.route('/zk')
    @deps.login_required
    def zk_page():
        return render_template('zk.html')

    @app.route('/zk/state')
    @deps.login_required
    def zk_state():
        user = deps.current_user()
        creds = [{'credential_id': c.credential_id, 'name': c.name}
                 for c in Credential.query.filter_by(user_id=user.id).order_by(Credential.id).all()]
        vault = vault_of(user)
        if not vault:
            return jsonify(ok=True, enabled=False, credentials=creds)
        clean_orphans(user)
        wraps = [{'id': w.id, 'kind': w.kind, 'credential_id': w.credential_id, 'wrapped': w.wrapped}
                 for w in ZkWrap.query.filter_by(user_id=user.id).order_by(ZkWrap.id).all()]
        entries = [{'id': e.id, 'ct': e.ct}
                   for e in ZkEntry.query.filter_by(user_id=user.id).order_by(ZkEntry.id).all()]
        return jsonify(ok=True, enabled=True, prf_salt=vault.prf_salt, credentials=creds,
                       wraps=wraps, entries=entries)

    @app.route('/zk/enable', methods=['POST'])
    @deps.login_required
    def zk_enable():
        user = deps.current_user()
        if vault_of(user):
            return fail('الخزنة الآمنة مفعّلة من قبل.', 409)
        body = request.get_json(silent=True) or {}
        salt = body.get('prf_salt')
        pk, rec = body.get('passkey_wrap') or {}, body.get('recovery_wrap')
        if not valid_blob(salt, 64) or not valid_blob(pk.get('wrapped'), MAX_WRAP_CHARS) \
                or not valid_blob(rec, MAX_WRAP_CHARS):
            return fail('بيانات غير صالحة.')
        cred = Credential.query.filter_by(user_id=user.id, credential_id=str(pk.get('credential_id'))).first()
        if not cred:
            return fail('الـ Passkey غير مسجّل لحسابك.')
        db.session.add(ZkVault(user_id=user.id, prf_salt=salt))
        db.session.add(ZkWrap(user_id=user.id, kind='passkey', credential_id=cred.credential_id, wrapped=pk['wrapped']))
        db.session.add(ZkWrap(user_id=user.id, kind='recovery', wrapped=rec))
        db.session.commit()
        deps.log_activity(user.id, 'zk_enable', 'تفعيل الخزنة الآمنة')
        return jsonify(ok=True)

    @app.route('/zk/wrap/add', methods=['POST'])
    @deps.login_required
    def zk_wrap_add():
        user = deps.current_user()
        if not vault_of(user):
            return fail('الخزنة الآمنة غير مفعّلة.', 404)
        body = request.get_json(silent=True) or {}
        cred = Credential.query.filter_by(user_id=user.id, credential_id=str(body.get('credential_id'))).first()
        if not cred or not valid_blob(body.get('wrapped'), MAX_WRAP_CHARS):
            return fail('بيانات غير صالحة.')
        if ZkWrap.query.filter_by(user_id=user.id, kind='passkey', credential_id=cred.credential_id).first():
            return fail('هذا الـ Passkey مربوط من قبل.', 409)
        db.session.add(ZkWrap(user_id=user.id, kind='passkey', credential_id=cred.credential_id, wrapped=body['wrapped']))
        db.session.commit()
        return jsonify(ok=True)

    @app.route('/zk/wrap/<int:wrap_id>/delete', methods=['POST'])
    @deps.login_required
    def zk_wrap_delete(wrap_id):
        user = deps.current_user()
        w = db.session.get(ZkWrap, wrap_id)
        if not w or w.user_id != user.id or w.kind != 'passkey':
            return fail('غير موجود.', 404)
        if ZkWrap.query.filter_by(user_id=user.id, kind='passkey').count() <= 1:
            return fail('لا يمكن إزالة آخر Passkey مربوط. استخدم «حذف الخزنة» إذا تريد إلغاءها.', 409)
        db.session.delete(w)
        db.session.commit()
        return jsonify(ok=True)

    @app.route('/zk/recovery/replace', methods=['POST'])
    @deps.login_required
    def zk_recovery_replace():
        user = deps.current_user()
        if not vault_of(user):
            return fail('الخزنة الآمنة غير مفعّلة.', 404)
        wrapped = (request.get_json(silent=True) or {}).get('wrapped')
        if not valid_blob(wrapped, MAX_WRAP_CHARS):
            return fail('بيانات غير صالحة.')
        ZkWrap.query.filter_by(user_id=user.id, kind='recovery').delete()
        db.session.add(ZkWrap(user_id=user.id, kind='recovery', wrapped=wrapped))
        db.session.commit()
        deps.log_activity(user.id, 'zk_recovery', 'تجديد مفتاح استرجاع الخزنة الآمنة')
        return jsonify(ok=True)

    def own_entry(entry_id, user):
        e = db.session.get(ZkEntry, entry_id)
        return e if e and e.user_id == user.id else None

    @app.route('/zk/entry', methods=['POST'])
    @deps.login_required
    def zk_entry_add():
        user = deps.current_user()
        if not vault_of(user):
            return fail('الخزنة الآمنة غير مفعّلة.', 404)
        ct = (request.get_json(silent=True) or {}).get('ct')
        if not valid_blob(ct, MAX_ENTRY_CHARS):
            return fail('بيانات غير صالحة.')
        if ZkEntry.query.filter_by(user_id=user.id).count() >= MAX_ENTRIES:
            return fail('وصلت للحد الأقصى من السجلات.', 409)
        e = ZkEntry(user_id=user.id, ct=ct)
        db.session.add(e)
        db.session.commit()
        return jsonify(ok=True, id=e.id)

    @app.route('/zk/entry/<int:entry_id>/update', methods=['POST'])
    @deps.login_required
    def zk_entry_update(entry_id):
        e = own_entry(entry_id, deps.current_user())
        if not e:
            return fail('غير موجود.', 404)
        ct = (request.get_json(silent=True) or {}).get('ct')
        if not valid_blob(ct, MAX_ENTRY_CHARS):
            return fail('بيانات غير صالحة.')
        e.ct = ct
        db.session.commit()
        return jsonify(ok=True)

    @app.route('/zk/entry/<int:entry_id>/delete', methods=['POST'])
    @deps.login_required
    def zk_entry_delete(entry_id):
        e = own_entry(entry_id, deps.current_user())
        if not e:
            return fail('غير موجود.', 404)
        db.session.delete(e)
        db.session.commit()
        return jsonify(ok=True)

    @app.route('/zk/destroy', methods=['POST'])
    @deps.login_required
    def zk_destroy():
        user = deps.current_user()
        if (request.get_json(silent=True) or {}).get('confirm') != 'DELETE':
            return fail('تأكيد غير صحيح.')
        ZkEntry.query.filter_by(user_id=user.id).delete()
        ZkWrap.query.filter_by(user_id=user.id).delete()
        ZkVault.query.filter_by(user_id=user.id).delete()
        db.session.commit()
        deps.log_activity(user.id, 'zk_destroy', 'حذف الخزنة الآمنة')
        return jsonify(ok=True)

    @app.route('/zk/breach/<prefix>', methods=['POST'])
    @deps.login_required
    def zk_breach(prefix):
        """وسيط HIBP: يستقبل 5 حروف من SHA-1 فقط، والمقارنة تصير بالمتصفح."""
        if not re.fullmatch(r'[0-9A-F]{5}', prefix):
            return fail('بادئة غير صالحة.')
        key = f'zk{deps.current_user().id}'
        if deps.breach_limiter.is_blocked(key):
            return fail('طلبات كثيرة، انتظر قليلاً.', 429)
        deps.breach_limiter.record(key)
        text = fetch_range(prefix)
        if text is None:
            return fail('تعذر الاتصال بخدمة الفحص.', 502)
        return jsonify(ok=True, text=text)
