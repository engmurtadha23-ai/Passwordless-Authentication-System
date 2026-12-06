"""ميزات إضافية: درجة أمان الحساب، مشاركة كلمة مرور لمرة واحدة، تصدير سجل النشاط."""
import csv
import hashlib
import io
import re
import secrets
from datetime import timedelta, timezone

from flask import abort, flash, make_response, redirect, render_template, request, url_for

from database import (ActivityLog, Password, RecoveryCode, SharedSecret, TotpItem, UserSession,
                      ZkVault, db, utc_now)
from health import analyze
from security import RateLimiter

SHARE_HOURS = (1, 24, 168)
MAX_ACTIVE_SHARES = 20
TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]{40,60}$')
IRAQ_TZ = timezone(timedelta(hours=3))


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def csv_safe(value):
    """حماية من CSV injection: أي خلية تبدأ برمز معادلة تُسبق بفاصلة عليا."""
    text = '' if value is None else str(value)
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text


# ---------------------------------------------------------------- درجة الأمان

def security_score(user, decrypt, now):
    """ترجع (الدرجة 0-100, قائمة عوامل). كل عامل: (نص، نقاط مكتسبة، نقاط كاملة، endpoint للإصلاح أو None)."""
    uid = user.id
    entries = Password.query.filter_by(user_id=uid).all()
    factors = []

    passkeys = len(user.credentials)
    factors.append(('سجّلت Passkey (الأقوى ضد التصيّد)', 30 if passkeys else 0, 30, 'security'))

    unused = RecoveryCode.query.filter_by(user_id=uid, used_at=None).count()
    factors.append(('عندك رموز استرجاع صالحة', 10 if unused else 0, 10, 'security'))

    if entries:
        report = analyze(entries, decrypt, now)
        pts = round(20 * report['score'] / 100)
        factors.append(('كلمات مرور خزنتك قوية وغير مكررة', pts, 20, 'health'))
    else:
        factors.append(('كلمات مرور خزنتك قوية وغير مكررة (أضف كلمات لنقيّمها)', 10, 20, 'add_password'))

    has_zk = ZkVault.query.filter_by(user_id=uid).first() is not None
    factors.append(('فعّلت الخزنة الآمنة (Zero-knowledge)', 10 if has_zk else 0, 10, 'zk_page'))

    contact = (5 if user.email else 0) + (5 if user.phone and user.phone_verified else 0)
    factors.append(('إيميل وهاتف موثّق للاسترجاع', contact, 10, 'settings'))

    sessions = UserSession.query.filter_by(user_id=uid).count()
    factors.append(('عدد الأجهزة المسجّلة قليل (3 أو أقل)', 5 if sessions <= 3 else 0, 5, 'sessions_page'))

    recent = now - timedelta(days=7)
    bad = ActivityLog.query.filter(ActivityLog.user_id == uid, ActivityLog.created_at >= recent,
                                   ActivityLog.action.in_(('login_failed', 'account_locked'))).count()
    factors.append(('ما كو محاولات دخول فاشلة آخر 7 أيام', 5 if bad == 0 else 0, 5, 'activity'))

    backup = ActivityLog.query.filter(ActivityLog.user_id == uid, ActivityLog.action == 'backup_export',
                                      ActivityLog.created_at >= now - timedelta(days=30)).first()
    factors.append(('سوّيت نسخة احتياطية آخر 30 يوم', 10 if backup else 0, 10, 'backup_page'))

    total = sum(f[1] for f in factors)
    return min(100, total), factors


def score_level(score):
    if score >= 85:
        return 'ممتاز', 'good'
    if score >= 65:
        return 'جيد', 'good'
    if score >= 40:
        return 'متوسط', 'warn'
    return 'ضعيف', 'bad'


# ---------------------------------------------------------------- التسجيل بالتطبيق

def init_extras(app, deps):
    share_limiter = RateLimiter(max_attempts=30, window_seconds=300)
    app.extensions['share_limiter'] = share_limiter

    def purge():
        now = utc_now()
        SharedSecret.query.filter(SharedSecret.created_at < now - timedelta(days=30)).delete()
        SharedSecret.query.filter(SharedSecret.expires_at < now, SharedSecret.viewed_at.is_(None)).delete()
        db.session.commit()

    def client_key():
        return 'share:' + (request.remote_addr or '?')

    def invalid_page():
        return render_template('share_invalid.html'), 404

    # ---------- إنشاء رابط (صاحب الحساب)
    @app.route('/vault/<int:entry_id>/share', methods=['GET', 'POST'])
    @deps.login_required
    def share_create(entry_id):
        user = deps.current_user()
        entry = Password.query.filter_by(id=entry_id, user_id=user.id).first()
        if not entry:
            abort(404)
        if request.method == 'GET':
            return render_template('share_new.html', entry=entry, hours=SHARE_HOURS)
        try:
            hours = int(request.form.get('hours', ''))
        except ValueError:
            abort(400)
        if hours not in SHARE_HOURS:
            abort(400)
        purge()
        active = SharedSecret.query.filter(SharedSecret.user_id == user.id, SharedSecret.viewed_at.is_(None)).count()
        if active >= MAX_ACTIVE_SHARES:
            flash('عندك روابط مشاركة كثيرة غير مستعملة. احذف بعضها أول.', 'error')
            return redirect(url_for('shares_page'))
        token = secrets.token_urlsafe(32)
        db.session.add(SharedSecret(
            user_id=user.id, token_hash=token_hash(token), site_name=entry.site_name,
            site_username=entry.site_username, encrypted_password=entry.encrypted_password,
            expires_at=utc_now() + timedelta(hours=hours)))
        db.session.commit()
        deps.log_activity(user.id, 'share_create', entry.site_name)
        link = request.host_url.rstrip('/') + url_for('share_view', token=token)
        return render_template('share_created.html', link=link, entry=entry, hours=hours)

    @app.route('/shares')
    @deps.login_required
    def shares_page():
        user = deps.current_user()
        purge()
        rows = SharedSecret.query.filter_by(user_id=user.id).order_by(SharedSecret.id.desc()).all()
        return render_template('shares.html', rows=rows, now=utc_now())

    @app.route('/shares/<int:share_id>/revoke', methods=['POST'])
    @deps.login_required
    def share_revoke(share_id):
        user = deps.current_user()
        row = SharedSecret.query.filter_by(id=share_id, user_id=user.id).first()
        if not row:
            abort(404)
        db.session.delete(row)
        db.session.commit()
        deps.log_activity(user.id, 'share_revoke', row.site_name)
        flash('تم إلغاء الرابط.', 'success')
        return redirect(url_for('shares_page'))

    # ---------- الاستلام (بدون حساب)
    def find_valid(token):
        if not TOKEN_RE.match(token or ''):
            return None
        row = SharedSecret.query.filter_by(token_hash=token_hash(token)).first()
        if not row or row.viewed_at is not None or row.expires_at < utc_now() or not row.encrypted_password:
            return None
        return row

    @app.route('/s/<token>')
    def share_view(token):
        if share_limiter.is_blocked(client_key()):
            return invalid_page()
        row = find_valid(token)
        if not row:
            share_limiter.record(client_key())
            return invalid_page()
        # GET لا يستهلك الرابط (حتى لا تحرقه معاينات واتساب/تلغرام)، الاستهلاك عند الضغط على الزر
        resp = make_response(render_template('share_open.html', token=token, row=row))
        resp.headers['X-Robots-Tag'] = 'noindex, nofollow'
        return resp

    @app.route('/s/<token>/reveal', methods=['POST'])
    def share_reveal(token):
        if share_limiter.is_blocked(client_key()):
            return invalid_page()
        if not TOKEN_RE.match(token or ''):
            share_limiter.record(client_key())
            return invalid_page()
        th = token_hash(token)
        now = utc_now()
        # استهلاك ذرّي: ينجح لطلب واحد فقط حتى لو وصل طلبان بنفس اللحظة
        claimed = (SharedSecret.query.filter(SharedSecret.token_hash == th, SharedSecret.viewed_at.is_(None),
                                             SharedSecret.expires_at >= now)
                   .update({'viewed_at': now}, synchronize_session=False))
        db.session.commit()
        if claimed != 1:
            share_limiter.record(client_key())
            return invalid_page()
        row = SharedSecret.query.filter_by(token_hash=th).first()
        plain = deps.safe_decrypt(row.encrypted_password) if row.encrypted_password else None
        site, username, owner = row.site_name, row.site_username, row.user_id
        row.encrypted_password = ''   # يُمسح نهائياً: لا يمكن عرضه مرة ثانية
        db.session.commit()
        if plain is None:
            return invalid_page()
        deps.log_activity(owner, 'share_view', site)
        resp = make_response(render_template('share_reveal.html', site=site, username=username, password=plain))
        resp.headers['X-Robots-Tag'] = 'noindex, nofollow'
        return resp

    # ---------- تصدير سجل النشاط
    @app.route('/activity/export.csv')
    @deps.login_required
    def activity_export():
        user = deps.current_user()
        labels = deps.action_labels
        logs = (ActivityLog.query.filter_by(user_id=user.id)
                .order_by(ActivityLog.created_at.desc(), ActivityLog.id.desc()).limit(5000).all())
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(['time_iraq', 'action', 'action_label', 'details', 'device'])
        for log in logs:
            when = log.created_at.replace(tzinfo=timezone.utc).astimezone(IRAQ_TZ).strftime('%Y-%m-%d %H:%M:%S')
            writer.writerow([when, csv_safe(log.action), csv_safe(labels.get(log.action, (log.action,))[0]),
                             csv_safe(log.details), csv_safe(log.device)])
        deps.log_activity(user.id, 'activity_export', f'{len(logs)} سجل')
        resp = make_response('\ufeff' + buf.getvalue())   # BOM ليفتح العربي صح بإكسل
        resp.mimetype = 'text/csv'
        resp.headers['Content-Disposition'] = 'attachment; filename="activity-log.csv"'
        return resp
