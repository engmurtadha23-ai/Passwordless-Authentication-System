// الدخول بدون كلمة مرور: Passkeys (WebAuthn) في المتصفح
(function () {
  'use strict';

  function b64uToBuf(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s), buf = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    return buf.buffer;
  }

  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf), s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function postBody(url, body) {
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': window.csrfToken() },
      body: JSON.stringify(body || {})
    }).then(function (r) {
      return r.json().catch(function () { return {}; });
    });
  }

  function show(box, text, kind) {
    if (!box) return;
    box.textContent = text;
    box.className = 'flash ' + (kind || 'error');
    box.classList.remove('hidden');
  }

  function friendly(err) {
    if (err && (err.name === 'NotAllowedError' || err.name === 'AbortError')) {
      return 'تم إلغاء العملية أو انتهت المهلة. حاول مرة ثانية.';
    }
    if (err && err.name === 'InvalidStateError') return 'هذا الجهاز مسجّل عندك من قبل.';
    if (err && err.name === 'SecurityError') return 'افتح الموقع عبر العنوان http://localhost:5000 (وليس 127.0.0.1).';
    return 'حدث خطأ: ' + (err && err.message ? err.message : 'غير معروف');
  }

  var supported = !!(window.PublicKeyCredential && navigator.credentials);

  function createCredential(options) {
    options.challenge = b64uToBuf(options.challenge);
    options.user.id = b64uToBuf(options.user.id);
    // نطلب PRF عند إنشاء الـ Passkey حتى تقدر الخزنة الآمنة تشتق منه مفتاح التشفير
    options.extensions = Object.assign({}, options.extensions || {}, { prf: {} });
    (options.excludeCredentials || []).forEach(function (c) { c.id = b64uToBuf(c.id); });
    return navigator.credentials.create({ publicKey: options }).then(function (cred) {
      return {
        id: cred.id,
        rawId: bufToB64u(cred.rawId),
        type: cred.type,
        authenticatorAttachment: cred.authenticatorAttachment || null,
        clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
        response: {
          clientDataJSON: bufToB64u(cred.response.clientDataJSON),
          attestationObject: bufToB64u(cred.response.attestationObject),
          transports: cred.response.getTransports ? cred.response.getTransports() : []
        }
      };
    });
  }

  function getCredential(options) {
    options.challenge = b64uToBuf(options.challenge);
    (options.allowCredentials || []).forEach(function (c) { c.id = b64uToBuf(c.id); });
    return navigator.credentials.get({ publicKey: options }).then(function (cred) {
      return {
        id: cred.id,
        rawId: bufToB64u(cred.rawId),
        type: cred.type,
        authenticatorAttachment: cred.authenticatorAttachment || null,
        clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
        response: {
          clientDataJSON: bufToB64u(cred.response.clientDataJSON),
          authenticatorData: bufToB64u(cred.response.authenticatorData),
          signature: bufToB64u(cred.response.signature),
          userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null
        }
      };
    });
  }

  function renderCodes(list, codes) {
    list.textContent = '';
    codes.forEach(function (c) {
      var li = document.createElement('li');
      li.textContent = c;
      list.appendChild(li);
    });
  }

  var msg = document.getElementById('pk-message');
  document.querySelectorAll('[data-pk-need]').forEach(function (el) {
    if (!supported) { el.disabled = true; }
  });
  if (!supported) show(msg, 'متصفحك لا يدعم Passkeys. استخدم Edge أو Chrome حديث.', 'info');

  // ---------- الدخول بـ Passkey ----------
  var loginBtn = document.getElementById('pk-login');
  if (loginBtn) {
    loginBtn.addEventListener('click', function () {
      loginBtn.disabled = true;
      postBody('/passkey/login/options').then(function (options) {
        if (options.error) throw new Error(options.error);
        return getCredential(options);
      }).then(function (credential) {
        return postBody('/passkey/login/verify', { credential: credential });
      }).then(function (res) {
        if (!res.ok) throw new Error(res.error || 'فشل الدخول.');
        window.location.href = res.redirect;
      }).catch(function (err) {
        show(msg, friendly(err));
        loginBtn.disabled = false;
      });
    });
  }

  // ---------- إنشاء حساب بدون كلمة مرور ----------
  var signupForm = document.getElementById('pk-signup-form');
  if (signupForm) {
    signupForm.addEventListener('submit', function (e) {
      e.preventDefault();
      var btn = signupForm.querySelector('button[type=submit]');
      var username = document.getElementById('pk-username').value.trim();
      btn.disabled = true;
      postBody('/passkey/signup/options', {
        username: username,
        email: document.getElementById('pk-email').value.trim(),
        phone: document.getElementById('pk-phone').value.trim()
      }).then(function (options) {
        if (options.error) throw new Error(options.error);
        return createCredential(options);
      }).then(function (credential) {
        return postBody('/passkey/signup/verify', { credential: credential, name: 'Passkey 1' });
      }).then(function (res) {
        if (!res.ok) throw new Error(res.error || 'فشل إنشاء الحساب.');
        renderCodes(document.getElementById('codes-list'), res.recovery_codes);
        document.getElementById('signup-step').classList.add('hidden');
        document.getElementById('codes-step').classList.remove('hidden');
        var go = document.getElementById('codes-continue');
        go.dataset.href = res.redirect;
      }).catch(function (err) {
        show(msg, friendly(err));
        btn.disabled = false;
      });
    });
  }

  var ack = document.getElementById('codes-ack');
  var cont = document.getElementById('codes-continue');
  if (ack && cont) {
    ack.addEventListener('change', function () { cont.disabled = !ack.checked; });
    cont.addEventListener('click', function () { window.location.href = cont.dataset.href; });
  }

  // ---------- إضافة Passkey (صفحة الأمان) ----------
  [document.getElementById('pk-add'), document.getElementById('pk-add-device')].forEach(function (addBtn) {
    if (!addBtn) { return; }
    var platform = addBtn.getAttribute('data-platform') === '1';
    addBtn.addEventListener('click', function () {
      addBtn.disabled = true;
      var typed = (document.getElementById('pk-name').value || '').trim();
      var name = typed || (platform ? 'بصمة/وجه هذا الجهاز' : '');
      postBody('/passkey/add/options', { platform: platform }).then(function (options) {
        if (options.error) throw new Error(options.error);
        return createCredential(options);
      }).then(function (credential) {
        return postBody('/passkey/add/verify', { credential: credential, name: name });
      }).then(function (res) {
        if (!res.ok) throw new Error(res.error || 'فشلت الإضافة.');
        window.location.reload();
      }).catch(function (err) {
        show(msg, friendly(err));
        addBtn.disabled = false;
      });
    });
  });

  // ---------- رموز الاسترجاع ----------
  var regen = document.getElementById('codes-regen');
  if (regen) {
    regen.addEventListener('click', function () {
      if (!window.confirm('الرموز القديمة كلها راح تتلغى. تكمل؟')) return;
      regen.disabled = true;
      postBody('/recovery/regenerate').then(function (res) {
        if (!res.ok) throw new Error(res.error || 'فشل التوليد.');
        renderCodes(document.getElementById('codes-list'), res.recovery_codes);
        document.getElementById('codes-panel').classList.remove('hidden');
        var left = document.getElementById('codes-left');
        if (left) left.textContent = res.recovery_codes.length;
      }).catch(function (err) { show(msg, friendly(err)); })
        .then(function () { regen.disabled = false; });
    });
  }

  var copyAll = document.getElementById('codes-copy');
  if (copyAll) {
    copyAll.addEventListener('click', function () {
      var text = Array.prototype.map.call(document.querySelectorAll('#codes-list li'), function (li) {
        return li.textContent;
      }).join('\n');
      if (navigator.clipboard) navigator.clipboard.writeText(text).then(function () {
        copyAll.textContent = 'تم النسخ';
      });
    });
  }
  var printBtn = document.getElementById('codes-print');
  if (printBtn) printBtn.addEventListener('click', function () { window.print(); });
  window.PK = { get: getCredential, post: postBody, friendly: friendly, supported: supported };
})();
