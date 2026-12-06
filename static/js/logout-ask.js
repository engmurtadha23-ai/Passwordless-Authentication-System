// سؤال قبل تسجيل الخروج: تريد نسخة احتياطية؟ (الخروج التلقائي بعد الخمول لا يمرّ من هنا)
(function () {
  'use strict';
  var form = document.getElementById('logout-form');
  var dlg = document.getElementById('logout-ask');
  if (!form || !dlg || typeof dlg.showModal !== 'function' || !form.hasAttribute('data-backup-ask')) { return; }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    dlg.showModal();
  });
  dlg.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-ask]');
    if (!btn) { return; }
    if (btn.getAttribute('data-ask') === 'logout') { form.submit(); }
    else { dlg.close(); }
  });
})();
