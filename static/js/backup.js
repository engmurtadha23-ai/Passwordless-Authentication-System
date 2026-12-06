// تصدير النسخة الاحتياطية: اختيار مكان الحفظ (Chrome/Edge) أو تنزيل عادي كبديل
(function () {
  'use strict';
  var form = document.getElementById('export-form');
  if (!form) { return; }
  var status = document.getElementById('backup-status');
  var pickBtn = document.getElementById('pick-save');
  var after = document.getElementById('after-logout');
  var wantsLogout = /[?&]after=logout(&|$)/.test(location.search);
  var blob = null, suggested = 'vault-backup.pmbackup';

  function say(msg, kind) {
    status.textContent = msg;
    status.className = 'flash ' + (kind || 'info');
  }
  function done() {
    say(form.getAttribute('data-msg-saved'), 'success');
    pickBtn.classList.add('hidden');
    if (wantsLogout) { after.classList.remove('hidden'); }
  }
  function fallbackDownload() {
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = suggested;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
    done();
  }
  function saveWithPicker() {
    return window.showSaveFilePicker({
      suggestedName: suggested,
      types: [{ description: 'Backup (.pmbackup)', accept: { 'application/octet-stream': ['.pmbackup'] } }]
    }).then(function (handle) {
      return handle.createWritable().then(function (w) {
        return w.write(blob).then(function () { return w.close(); });
      });
    }).then(done).catch(function (err) {
      if (err && err.name === 'AbortError') { say(form.getAttribute('data-msg-cancel'), 'error'); }
      else if (err && err.name === 'SecurityError') { say(form.getAttribute('data-msg-pick'), 'info'); pickBtn.classList.remove('hidden'); }
      else { fallbackDownload(); }
    });
  }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    say('...', 'info');
    fetch(form.action, { method: 'POST', body: new FormData(form), credentials: 'same-origin' })
      .then(function (r) {
        if (!r.ok || (r.headers.get('Content-Type') || '').indexOf('octet-stream') < 0) { throw new Error('bad'); }
        var cd = r.headers.get('Content-Disposition') || '';
        var m = /filename="([^"]+)"/.exec(cd);
        if (m) { suggested = m[1]; }
        return r.blob();
      })
      .then(function (b) {
        blob = b;
        form.querySelector('[name=backup_password]').value = '';
        if (typeof window.showSaveFilePicker === 'function') { return saveWithPicker(); }
        fallbackDownload();
      })
      .catch(function () { say(form.getAttribute('data-msg-error'), 'error'); });
  });
  pickBtn.addEventListener('click', function () { if (blob) { saveWithPicker(); } });
  after.addEventListener('click', function (e) {
    if (e.target.closest('[data-ask=finish-logout]')) { document.getElementById('logout-form').submit(); }
  });
})();
