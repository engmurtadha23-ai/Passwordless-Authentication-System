"""رموز TOTP + النسخ الاحتياطي المشفّر (تصدير/استيراد)."""
from datetime import datetime, timezone

from flask import Response, abort, flash, jsonify, redirect, render_template, request, url_for

from backup import BackupError, seal, unseal
from database import Password, TotpItem, db
from encryption import encrypt_password, safe_decrypt
from security import RateLimiter
from totp import clean_secret, current_code, parse_otpauth

MIN_BACKUP_PASSWORD = 10
MAX_BACKUP_BYTES = 1024 * 1024


def init_vault_tools(app, deps):
    backup_limiter = RateLimiter(max_attempts=5, window_seconds=300)
    app.config['MAX_CONTENT_LENGTH'] = MAX_BACKUP_BYTES + 4096

    def own_totp(item_id):
        item = db.session.get(TotpItem, item_id)
        if item is None or item.user_id != deps.current_user().id:
            abort(404)
        return item

    # ------------------------------------------------ TOTP
    @app.route('/totp')
    @deps.login_required
    def totp_page():
        items = TotpItem.query.filter_by(user_id=deps.current_user().id).order_by(TotpItem.issuer).all()
        return render_template('totp.html', items=items)

    @app.route('/totp/add', methods=['POST'])
    @deps.login_required
    def totp_add():
        user = deps.current_user()
        uri = request.form.get('uri', '').strip()
        if uri:
            data = parse_otpauth(uri)
            if not data:
                flash('رابط otpauth غير صالح.', 'error')
                return redirect(url_for('totp_page'))
        else:
            secret = clean_secret(request.form.get('secret', ''))
            issuer = request.form.get('issuer', '').strip()[:120]
            if not issuer or not secret:
                flash('اكتب اسم الخدمة وسراً صالحاً (Base32، 16 حرف أو أكثر).', 'error')
                return redirect(url_for('totp_page'))
            data = {'issuer': issuer, 'account': request.form.get('account', '').strip()[:120],
                    'secret': secret, 'digits': 6, 'period': 30}
        db.session.add(TotpItem(user_id=user.id, issuer=data['issuer'][:120], account=data['account'][:120],
                                encrypted_secret=encrypt_password(data['secret']),
                                digits=data['digits'], period=data['period']))
        db.session.commit()
        deps.log_activity(user.id, 'totp_add', data['issuer'])
        flash('تمت إضافة رمز التحقق الثنائي.', 'success')
        return redirect(url_for('totp_page'))

    @app.route('/totp/<int:item_id>/code', methods=['POST'])
    @deps.login_required
    def totp_code(item_id):
        item = own_totp(item_id)
        secret = safe_decrypt(item.encrypted_secret)
        if secret is None:
            return jsonify(ok=False, error='تعذر فك التشفير.'), 500
        code, remaining = current_code(secret, item.digits or 6, item.period or 30)
        return jsonify(ok=True, code=code, remaining=remaining, period=item.period or 30)

    @app.route('/totp/<int:item_id>/delete', methods=['POST'])
    @deps.login_required
    def totp_delete(item_id):
        item = own_totp(item_id)
        name = item.issuer
        db.session.delete(item)
        db.session.commit()
        deps.log_activity(deps.current_user().id, 'totp_delete', name)
        flash('تم حذف الرمز.', 'info')
        return redirect(url_for('totp_page'))

    # ------------------------------------------------ النسخ الاحتياطي
    @app.route('/backup')
    @deps.login_required
    def backup_page():
        return render_template('backup.html', min_len=MIN_BACKUP_PASSWORD)

    @app.route('/backup/export', methods=['POST'])
    @deps.login_required
    def backup_export():
        user = deps.current_user()
        password = request.form.get('backup_password', '')
        if len(password) < MIN_BACKUP_PASSWORD:
            flash(f'كلمة سر النسخة لازم تكون {MIN_BACKUP_PASSWORD} أحرف على الأقل.', 'error')
            return redirect(url_for('backup_page'))
        passwords, skipped = [], 0
        for e in Password.query.filter_by(user_id=user.id).all():
            plain = safe_decrypt(e.encrypted_password)
            if plain is None:
                skipped += 1
                continue
            passwords.append({'site_name': e.site_name, 'site_username': e.site_username,
                              'password': plain, 'category': e.category or 'عام'})
        totps = []
        for t in TotpItem.query.filter_by(user_id=user.id).all():
            secret = safe_decrypt(t.encrypted_secret)
            if secret is None:
                skipped += 1
                continue
            totps.append({'issuer': t.issuer, 'account': t.account, 'secret': secret,
                          'digits': t.digits or 6, 'period': t.period or 30})
        blob = seal({'exported_at': datetime.now(timezone.utc).isoformat(),
                     'passwords': passwords, 'totp': totps}, password)
        deps.log_activity(user.id, 'backup_export', f'{len(passwords)} كلمة، {len(totps)} TOTP')
        name = 'vault-backup-' + datetime.now(timezone.utc).strftime('%Y%m%d') + '.pmbackup'
        return Response(blob, mimetype='application/octet-stream',
                        headers={'Content-Disposition': f'attachment; filename="{name}"',
                                 'Cache-Control': 'no-store'})

    @app.route('/backup/import', methods=['POST'])
    @deps.login_required
    def backup_import():
        user = deps.current_user()
        key = f'u{user.id}'
        if backup_limiter.is_blocked(key):
            flash('محاولات كثيرة. انتظر قليلاً.', 'error')
            return redirect(url_for('backup_page'))
        upload = request.files.get('file')
        if not upload or not upload.filename:
            flash('اختر ملف النسخة الاحتياطية.', 'error')
            return redirect(url_for('backup_page'))
        raw = upload.read(MAX_BACKUP_BYTES + 1)
        if len(raw) > MAX_BACKUP_BYTES:
            flash('الملف كبير جداً.', 'error')
            return redirect(url_for('backup_page'))
        try:
            data = unseal(raw.decode('utf-8'), request.form.get('backup_password', ''))
        except (BackupError, UnicodeDecodeError) as exc:
            backup_limiter.record(key)
            flash(str(exc) if isinstance(exc, BackupError) else 'الملف ليس نسخة احتياطية صالحة.', 'error')
            return redirect(url_for('backup_page'))
        backup_limiter.reset(key)

        existing = {(e.site_name, e.site_username, safe_decrypt(e.encrypted_password))
                    for e in Password.query.filter_by(user_id=user.id).all()}
        added = dup = bad = 0
        for item in data.get('passwords', []):
            try:
                name = str(item['site_name'])[:120]
                uname = str(item['site_username'])[:120]
                pw = str(item['password'])
            except (KeyError, TypeError):
                bad += 1
                continue
            if not name or not pw:
                bad += 1
                continue
            if (name, uname, pw) in existing:
                dup += 1
                continue
            existing.add((name, uname, pw))
            db.session.add(Password(user_id=user.id, site_name=name, site_username=uname,
                                    encrypted_password=encrypt_password(pw),
                                    category=str(item.get('category') or 'عام')[:50]))
            added += 1
        have_totp = {(t.issuer, t.account, safe_decrypt(t.encrypted_secret))
                     for t in TotpItem.query.filter_by(user_id=user.id).all()}
        added_totp = 0
        for item in data.get('totp', []):
            try:
                secret = clean_secret(str(item['secret']))
                issuer = str(item['issuer'])[:120]
                account = str(item.get('account', ''))[:120]
            except (KeyError, TypeError):
                bad += 1
                continue
            if not secret or not issuer:
                bad += 1
                continue
            if (issuer, account, secret) in have_totp:
                dup += 1
                continue
            have_totp.add((issuer, account, secret))
            db.session.add(TotpItem(user_id=user.id, issuer=issuer, account=account,
                                    encrypted_secret=encrypt_password(secret),
                                    digits=int(item.get('digits', 6)) if int(item.get('digits', 6)) in (6, 7, 8) else 6,
                                    period=int(item.get('period', 30)) if 15 <= int(item.get('period', 30)) <= 120 else 30))
            added_totp += 1
        db.session.commit()
        deps.log_activity(user.id, 'backup_import', f'{added} كلمة، {added_totp} TOTP')
        flash(f'تم الاستيراد: {added} كلمة مرور و{added_totp} رمز TOTP. '
              f'تخطينا {dup} مكرر و{bad} غير صالح.', 'success')
        return redirect(url_for('backup_page'))
