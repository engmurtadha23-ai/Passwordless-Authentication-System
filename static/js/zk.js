// الخزنة الآمنة (Zero-knowledge): التشفير وفك التشفير بالمتصفح فقط.
// مفتاح الخزنة (DEK) عشوائي، ويُغلَّف بمفتاح يطلع من الـ Passkey (WebAuthn PRF) أو من مفتاح استرجاع.
(function () {
  'use strict';

  var enc = new TextEncoder(), dec = new TextDecoder();
  var AAD_WRAP = enc.encode('zk-wrap-v1'), AAD_ENTRY = enc.encode('zk-entry-v1');
  var LOCK_MS = 5 * 60 * 1000;
  var OLD_MS = 365 * 24 * 3600 * 1000;
  var B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

  var state = null;       // حالة السيرفر
  var dek = null;         // مفتاح الخزنة (بالذاكرة فقط)
  var entries = [];       // [{id, data|null}]
  var lockTimer = null;

  function $(id) { return document.getElementById(id); }

  // ---------------------------------------------------------------- ترميز
  function toB64(buf) {
    var b = new Uint8Array(buf), s = '';
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s);
  }
  function fromB64(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function toB64u(buf) { return toB64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function rand(n) { return crypto.getRandomValues(new Uint8Array(n)); }

  function b32encode(bytes) {
    var bits = 0, value = 0, out = '';
    for (var i = 0; i < bytes.length; i++) {
      value = (value << 8) | bytes[i]; bits += 8;
      while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += B32[(value << (5 - bits)) & 31];
    return out;
  }
  function b32decode(str) {
    var bits = 0, value = 0, out = [];
    str = str.toUpperCase().replace(/[^A-Z2-7]/g, '');
    for (var i = 0; i < str.length; i++) {
      value = (value << 5) | B32.indexOf(str[i]); bits += 5;
      if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
    }
    return new Uint8Array(out);
  }
  function groupKey(s) { return s.match(/.{1,4}/g).join('-'); }

  // ---------------------------------------------------------------- التشفير
  async function kekFrom(secret, info) {
    var base = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(info) },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function seal(key, bytes, aad) {
    var iv = rand(12);
    var ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: aad }, key, bytes));
    var out = new Uint8Array(12 + ct.length);
    out.set(iv, 0); out.set(ct, 12);
    return toB64(out);
  }
  async function open(key, b64, aad) {
    var all = fromB64(b64);
    var plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: all.slice(0, 12), additionalData: aad }, key, all.slice(12));
    return new Uint8Array(plain);
  }
  async function newDek() {
    return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }
  async function importDek(raw) {
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }
  async function wrapDek(kek) {
    return seal(kek, new Uint8Array(await crypto.subtle.exportKey('raw', dek)), AAD_WRAP);
  }
  async function encryptEntry(data) { return seal(dek, enc.encode(JSON.stringify(data)), AAD_ENTRY); }
  async function decryptEntry(ct) { return JSON.parse(dec.decode(await open(dek, ct, AAD_ENTRY))); }

  // ---------------------------------------------------------------- PRF
  async function prfAssert(credentialIds, saltB64) {
    var options = {
      challenge: rand(32),
      allowCredentials: credentialIds.map(function (id) { return { type: 'public-key', id: fromB64(id) }; }),
      userVerification: 'required',
      timeout: 60000,
      extensions: { prf: { eval: { first: fromB64(saltB64) } } }
    };
    var cred = await navigator.credentials.get({ publicKey: options });
    var ext = cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
    if (!ext.prf || !ext.prf.results || !ext.prf.results.first) throw new Error('PRF_UNSUPPORTED');
    return { credentialId: toB64u(cred.rawId), secret: new Uint8Array(ext.prf.results.first) };
  }

  // ---------------------------------------------------------------- الشبكة والواجهة
  function api(url, body) {
    return fetch(url, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': window.csrfToken() },
      body: JSON.stringify(body || {})
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (d) { d._status = r.status; return d; });
    });
  }

  function msg(text, kind) {
    var box = $('zk-msg');
    if (!text) { box.classList.add('hidden'); return; }
    box.textContent = text;
    box.className = 'flash ' + (kind || 'error');
  }

  function friendly(err) {
    var n = err && err.name, m = err && err.message;
    if (m === 'PRF_UNSUPPORTED') {
      return 'جهازك أو الـ Passkey الحالي ما يدعم PRF. جرّب Chrome أو Edge حديث، أو أضف Passkey جديداً من صفحة الأمان (يُنشأ بدعم PRF) وارجع.';
    }
    if (n === 'NotAllowedError' || n === 'AbortError') return 'تم إلغاء العملية أو انتهت المهلة.';
    if (n === 'OperationError') return 'فشل فك التشفير: المفتاح غير صحيح.';
    if (m && /[\u0600-\u06FF]/.test(m)) return m;
    return 'حدث خطأ: ' + (m || n || 'غير معروف');
  }

  var PANELS = ['zk-loading', 'zk-unsupported', 'zk-nopasskey', 'zk-setup', 'zk-newkey', 'zk-locked', 'zk-open'];
  function show(id) {
    PANELS.forEach(function (p) { $(p).classList.toggle('hidden', p !== id); });
  }

  function el(tag, attrs, children) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === 'text') e.textContent = attrs[k];
      else if (k === 'class') e.className = attrs[k];
      else e.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) { e.appendChild(c); });
    return e;
  }
  function button(text, cls, fn) {
    var b = el('button', { type: 'button', class: 'btn ' + cls + ' btn-sm', text: text });
    b.addEventListener('click', fn);
    return b;
  }

  // ---------------------------------------------------------------- القفل التلقائي
  function bump() {
    clearTimeout(lockTimer);
    if (dek) lockTimer = setTimeout(lock, LOCK_MS);
  }
  ['click', 'keydown', 'mousemove', 'touchstart'].forEach(function (ev) {
    document.addEventListener(ev, bump, { passive: true });
  });

  function lock() {
    dek = null; entries = [];
    clearTimeout(lockTimer);
    $('zk-form').reset(); $('zk-form').classList.add('hidden');
    $('zk-list').textContent = '';
    if (state && state.enabled) show('zk-locked');
  }

  // ---------------------------------------------------------------- تحميل الحالة
  async function load() {
    var r = await fetch('/zk/state', { credentials: 'same-origin' }).then(function (x) { return x.json(); });
    state = r;
    if (!r.ok) { msg('تعذر تحميل الحالة.'); return; }
    if (!r.enabled) {
      show(r.credentials.length ? 'zk-setup' : 'zk-nopasskey');
    } else if (dek) {
      await decryptAll(); render();
    } else {
      show('zk-locked');
    }
  }

  async function decryptAll() {
    entries = [];
    for (var i = 0; i < state.entries.length; i++) {
      var e = state.entries[i], data = null;
      try { data = await decryptEntry(e.ct); } catch (err) { data = null; }
      entries.push({ id: e.id, data: data });
    }
  }

  // ---------------------------------------------------------------- التفعيل والفتح
  async function enable() {
    msg('');
    try {
      var saltB64 = toB64(rand(32));
      var ids = state.credentials.map(function (c) { return c.credential_id; });
      var a = await prfAssert(ids, saltB64);
      dek = await newDek();
      var recBytes = rand(20);
      var passkeyWrap = await wrapDek(await kekFrom(a.secret, 'zk-kek-passkey-v1'));
      var recWrap = await wrapDek(await kekFrom(recBytes, 'zk-kek-recovery-v1'));
      var r = await api('/zk/enable', {
        prf_salt: saltB64,
        passkey_wrap: { credential_id: a.credentialId, wrapped: passkeyWrap },
        recovery_wrap: recWrap
      });
      if (!r.ok) { dek = null; msg(r.error || 'فشل التفعيل.'); return; }
      $('rec-show').textContent = groupKey(b32encode(recBytes));
      $('rec-saved').checked = false; $('rec-continue').disabled = true;
      show('zk-newkey');
      bump();
    } catch (err) { dek = null; msg(friendly(err)); }
  }

  async function unlockPasskey() {
    msg('');
    try {
      var ids = state.wraps.filter(function (w) { return w.kind === 'passkey'; })
        .map(function (w) { return w.credential_id; });
      var a = await prfAssert(ids, state.prf_salt);
      var wrap = state.wraps.filter(function (w) { return w.kind === 'passkey' && w.credential_id === a.credentialId; })[0];
      if (!wrap) throw new Error('هذا الـ Passkey غير مربوط بالخزنة.');
      var raw = await open(await kekFrom(a.secret, 'zk-kek-passkey-v1'), wrap.wrapped, AAD_WRAP);
      dek = await importDek(raw);
      await decryptAll(); render(); bump();
    } catch (err) { dek = null; msg(friendly(err)); }
  }

  async function unlockRecovery() {
    msg('');
    try {
      var bytes = b32decode($('rec-input').value);
      if (bytes.length !== 20) throw new Error('مفتاح الاسترجاع غير صحيح.');
      var wrap = state.wraps.filter(function (w) { return w.kind === 'recovery'; })[0];
      var raw = await open(await kekFrom(bytes, 'zk-kek-recovery-v1'), wrap.wrapped, AAD_WRAP);
      dek = await importDek(raw);
      $('rec-input').value = '';
      await decryptAll(); render(); bump();
    } catch (err) {
      dek = null;
      msg(err && err.name === 'OperationError' ? 'مفتاح الاسترجاع غير صحيح.' : friendly(err));
    }
  }

  // ---------------------------------------------------------------- العرض
  function level(pw) { return window.passwordStrength ? window.passwordStrength(pw).level : 2; }

  function analyze() {
    var counts = {}, now = Date.now(), rows = [];
    entries.forEach(function (e) { if (e.data) counts[e.data.pw] = (counts[e.data.pw] || 0) + 1; });
    entries.forEach(function (e) {
      var d = e.data, issues = [];
      if (d) {
        if (level(d.pw) <= 1) issues.push('weak');
        if (counts[d.pw] > 1) issues.push('reused');
        if (now - (d.t || now) > OLD_MS) issues.push('old');
      }
      var pen = { weak: 40, reused: 30, old: 15 }, score = 100;
      issues.forEach(function (i) { score -= pen[i]; });
      rows.push({ e: e, issues: issues, score: Math.max(0, score) });
    });
    return rows;
  }

  function renderHealth(rows) {
    var box = $('zk-health');
    box.textContent = '';
    if (!rows.length) { box.appendChild(el('span', { text: 'الخزنة فاضية. أضف أول كلمة مرور.' })); return; }
    var avg = Math.round(rows.reduce(function (s, r) { return s + r.score; }, 0) / rows.length);
    function count(k) { return rows.filter(function (r) { return r.issues.indexOf(k) !== -1; }).length; }
    box.appendChild(el('b', { text: 'درجة الصحة: ' + avg + '/100' }));
    box.appendChild(el('span', { class: 'hint', text:
      ' · ضعيفة ' + count('weak') + ' · مكررة ' + count('reused') + ' · قديمة ' + count('old') }));
  }

  function render() {
    show('zk-open');
    var rows = analyze();
    renderHealth(rows);
    var q = $('zk-search').value.trim().toLowerCase();
    var list = $('zk-list');
    list.textContent = '';
    rows.forEach(function (r) {
      var d = r.e.data;
      if (d && q && (d.site + ' ' + d.user).toLowerCase().indexOf(q) === -1) return;
      list.appendChild(card(r));
    });
    renderKeys();
  }

  var TAGS = { weak: 'ضعيفة', reused: 'مكررة', old: 'قديمة' };

  function card(r) {
    var e = r.e, d = e.data;
    var c = el('article', { class: 'card entry' });
    if (!d) {
      c.appendChild(el('p', { class: 'hint', text: 'سجل تعذر فك تشفيره (مفتاح مختلف أو بيانات تالفة).' }));
      c.appendChild(button('حذف', 'btn-danger', function () { removeEntry(e.id); }));
      return c;
    }
    c.appendChild(el('div', { class: 'entry-head' }, [
      el('h3', { text: d.site }), el('span', { class: 'chip ltr', text: d.user || '' })]));
    var pwSpan = el('span', { class: 'val zk-pw', text: '••••••••••' });
    var shown = false;
    c.appendChild(el('div', { class: 'field-line' }, [pwSpan,
      button('إظهار', 'btn-ghost', function (ev) {
        shown = !shown; pwSpan.textContent = shown ? d.pw : '••••••••••'; ev.target.textContent = shown ? 'إخفاء' : 'إظهار';
      }),
      button('نسخ', 'btn-ghost', function (ev) {
        if (navigator.clipboard) navigator.clipboard.writeText(d.pw).catch(function () {});
        ev.target.textContent = 'تم'; setTimeout(function () { ev.target.textContent = 'نسخ'; }, 1200);
        setTimeout(function () { if (navigator.clipboard) navigator.clipboard.writeText('').catch(function () {}); }, 30000);
      })]));
    var tags = el('div', { class: 'tags' });
    r.issues.forEach(function (i) { tags.appendChild(el('span', { class: 'tag ' + i, text: TAGS[i] })); });
    var leak = el('span', { class: 'tag leaked hidden', text: 'مسربة' });
    tags.appendChild(leak);
    c.appendChild(tags);
    c.appendChild(el('div', { class: 'entry-actions' }, [
      button('فحص التسريب', 'btn-ghost', function (ev) { checkLeak(d.pw, leak, ev.target); }),
      button('تعديل', 'btn-ghost', function () { openForm(e); }),
      button('حذف', 'btn-danger', function () {
        if (window.confirm('تحذف ' + d.site + '؟')) removeEntry(e.id);
      })]));
    return c;
  }

  async function checkLeak(pw, tag, btn) {
    btn.disabled = true; btn.textContent = '...';
    try {
      var hash = Array.prototype.map.call(new Uint8Array(
        await crypto.subtle.digest('SHA-1', enc.encode(pw))), function (b) { return ('0' + b.toString(16)).slice(-2); })
        .join('').toUpperCase();
      var r = await api('/zk/breach/' + hash.slice(0, 5));
      if (!r.ok) { btn.textContent = r.error || 'تعذر الفحص'; btn.disabled = false; return; }
      var suffix = hash.slice(5), count = 0;
      r.text.split('\n').forEach(function (line) {
        var p = line.trim().split(':');
        if (p[0] === suffix) count = parseInt(p[1], 10) || 0;
      });
      if (count > 0) { tag.textContent = 'مسربة ' + count + ' مرة'; tag.classList.remove('hidden'); btn.textContent = 'مسربة!'; }
      else btn.textContent = 'سليمة';
    } catch (err) { btn.textContent = 'تعذر الفحص'; }
    btn.disabled = false;
  }

  function renderKeys() {
    var ul = $('zk-keys'); ul.textContent = '';
    state.credentials.forEach(function (c) {
      var wrap = state.wraps.filter(function (w) { return w.kind === 'passkey' && w.credential_id === c.credential_id; })[0];
      var li = el('li', {}, [el('b', { text: c.name || 'Passkey' }),
        el('span', { class: 'tags' }, [el('span', { class: 'tag' + (wrap ? '' : ' weak'), text: wrap ? 'مربوط' : 'غير مربوط' })])]);
      if (wrap) li.appendChild(button('إزالة الربط', 'btn-ghost', function () { unlinkKey(wrap.id); }));
      else li.appendChild(button('ربط', 'btn-primary', function () { linkKey(c.credential_id); }));
      ul.appendChild(li);
    });
  }

  // ---------------------------------------------------------------- إدارة السجلات
  function openForm(entry) {
    $('f-id').value = entry ? entry.id : '';
    $('f-site').value = entry ? entry.data.site : '';
    $('f-user').value = entry ? entry.data.user : '';
    $('f-pass').value = entry ? entry.data.pw : '';
    $('zk-form').classList.remove('hidden');
    $('f-site').focus();
  }

  async function saveEntry(ev) {
    ev.preventDefault(); msg('');
    var id = $('f-id').value;
    var old = id ? entries.filter(function (e) { return String(e.id) === id; })[0] : null;
    var data = { site: $('f-site').value.trim(), user: $('f-user').value.trim(), pw: $('f-pass').value,
      t: Date.now(), c: old && old.data ? old.data.c : Date.now() };
    if (old && old.data && old.data.pw === data.pw) data.t = old.data.t;   // كلمة المرور ما تغيرت
    if (!data.site || !data.pw) return;
    var ct = await encryptEntry(data);
    var r = id ? await api('/zk/entry/' + id + '/update', { ct: ct }) : await api('/zk/entry', { ct: ct });
    if (!r.ok) { msg(r.error || 'فشل الحفظ.'); return; }
    $('zk-form').reset(); $('zk-form').classList.add('hidden');
    await load();
  }

  async function removeEntry(id) {
    var r = await api('/zk/entry/' + id + '/delete');
    if (!r.ok) msg(r.error || 'فشل الحذف.'); else await load();
  }

  async function linkKey(credentialId) {
    msg('');
    try {
      var a = await prfAssert([credentialId], state.prf_salt);
      var wrapped = await wrapDek(await kekFrom(a.secret, 'zk-kek-passkey-v1'));
      var r = await api('/zk/wrap/add', { credential_id: a.credentialId, wrapped: wrapped });
      if (!r.ok) { msg(r.error || 'فشل الربط.'); return; }
      msg('تم ربط الـ Passkey.', 'success');
      await load();
    } catch (err) { msg(friendly(err)); }
  }

  async function unlinkKey(wrapId) {
    var r = await api('/zk/wrap/' + wrapId + '/delete');
    if (!r.ok) msg(r.error || 'فشلت الإزالة.'); else await load();
  }

  async function newRecovery() {
    if (!window.confirm('يتبطّل مفتاح الاسترجاع القديم. تكمل؟')) return;
    var recBytes = rand(20);
    var wrapped = await wrapDek(await kekFrom(recBytes, 'zk-kek-recovery-v1'));
    var r = await api('/zk/recovery/replace', { wrapped: wrapped });
    if (!r.ok) { msg(r.error || 'فشل.'); return; }
    await load();
    $('rec-show').textContent = groupKey(b32encode(recBytes));
    $('rec-saved').checked = false; $('rec-continue').disabled = true;
    show('zk-newkey');
  }

  async function destroy() {
    var word = window.prompt('هذا يحذف كل السجلات المشفّرة نهائياً. اكتب DELETE للتأكيد:');
    if (word !== 'DELETE') return;
    var r = await api('/zk/destroy', { confirm: 'DELETE' });
    if (!r.ok) { msg(r.error || 'فشل.'); return; }
    dek = null; entries = [];
    await load();
  }

  function genPassword() {
    var chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+';
    var out = '', buf = rand(20);
    for (var i = 0; i < buf.length; i++) out += chars[buf[i] % chars.length];
    $('f-pass').value = out;
    $('f-pass').type = 'text';
  }

  // ---------------------------------------------------------------- تشغيل
  function init() {
    if (!window.PublicKeyCredential || !window.crypto || !crypto.subtle || !window.isSecureContext) {
      show('zk-unsupported'); return;
    }
    $('enable-btn').addEventListener('click', enable);
    $('unlock-pk').addEventListener('click', unlockPasskey);
    $('unlock-rec').addEventListener('click', unlockRecovery);
    $('rec-saved').addEventListener('change', function (e) { $('rec-continue').disabled = !e.target.checked; });
    $('rec-copy').addEventListener('click', function () {
      if (navigator.clipboard) navigator.clipboard.writeText($('rec-show').textContent).catch(function () {});
    });
    $('rec-continue').addEventListener('click', function () {
      $('rec-show').textContent = '';
      load();
    });
    $('zk-add').addEventListener('click', function () { openForm(null); });
    $('f-cancel').addEventListener('click', function () { $('zk-form').reset(); $('zk-form').classList.add('hidden'); });
    $('zk-form').addEventListener('submit', saveEntry);
    $('f-gen').addEventListener('click', genPassword);
    $('zk-lock').addEventListener('click', lock);
    $('zk-search').addEventListener('input', render);
    $('zk-newrec').addEventListener('click', newRecovery);
    $('zk-destroy').addEventListener('click', destroy);
    load();
  }

  init();
})();
