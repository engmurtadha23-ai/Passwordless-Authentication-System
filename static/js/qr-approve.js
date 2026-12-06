// صفحة الموبايل: اكتب الرقم ثم أكّد بالبصمة (Passkey) أو بكلمة المرور
(function () {
  'use strict';
  var root = document.getElementById('qr-approve');
  if (!root || !window.PK) { return; }
  var token = root.getAttribute('data-token');
  var hasPasskey = root.getAttribute('data-passkey') === '1';
  var msg = document.getElementById('qr-msg');
  var codeEl = document.getElementById('qr-code');
  var passEl = document.getElementById('qr-pass');
  var approveBtn = document.getElementById('qr-approve-btn');
  var denyBtn = document.getElementById('qr-deny-btn');
  var needPassword = false;

  function say(text, kind) { msg.textContent = text; msg.className = 'flash ' + (kind || 'error'); }
  function finish(text, kind) {
    say(text, kind);
    root.querySelectorAll('input, .form-actions, #qr-step-code, #qr-step-pass').forEach(function (el) { el.classList.add('hidden'); });
  }
  function url(suffix) { return '/qr/approve/' + encodeURIComponent(token) + suffix; }

  approveBtn.addEventListener('click', function () {
    var code = (codeEl.value || '').trim();
    if (!needPassword && !/^\d{2}$/.test(code)) { say(root.getAttribute('data-msg-code')); return; }
    approveBtn.disabled = true;
    var work;
    if (needPassword) {
      work = window.PK.post(url('/verify'), { password: passEl.value });
    } else {
      work = window.PK.post(url('/options'), { code: code }).then(function (opt) {
        if (opt.error) { throw new Error(opt.error); }
        if (opt.method === 'password' || !hasPasskey) {
          needPassword = true;
          document.getElementById('qr-step-pass').classList.remove('hidden');
          document.getElementById('qr-step-code').classList.add('hidden');
          say('', 'info'); msg.classList.add('hidden');
          return null;
        }
        return window.PK.get(opt).then(function (credential) {
          return window.PK.post(url('/verify'), { credential: credential });
        });
      });
    }
    work.then(function (res) {
      if (res === null) { return; }
      if (!res || !res.ok) { throw new Error((res && res.error) || 'فشلت الموافقة.'); }
      finish(root.getAttribute('data-msg-done'), 'success');
    }).catch(function (err) { say(err && err.name === 'Error' ? err.message : window.PK.friendly(err)); })
      .then(function () { approveBtn.disabled = false; });
  });
  denyBtn.addEventListener('click', function () {
    window.PK.post(url('/deny'), {}).then(function () { finish(root.getAttribute('data-msg-denied'), 'info'); });
  });
})();
