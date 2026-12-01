// قفل تلقائي: بعد فترة بدون نشاط يتم تسجيل الخروج
(function () {
  'use strict';

  var minutes = parseInt(document.body.getAttribute('data-session-minutes'), 10) || 5;
  var limit = minutes * 60 * 1000;
  var deadline = Date.now() + limit;
  var timerEl = document.getElementById('lock-timer');
  var form = document.getElementById('logout-form');
  // المؤقت يعدّ تصاعدياً من لحظة تسجيل الدخول (القفل بعد الخمول يبقى شغالاً بالخلفية)
  var loadedAt = Date.now();
  var baseElapsed = parseInt(document.body.getAttribute('data-session-elapsed'), 10) || 0;

  function reset() { deadline = Date.now() + limit; }
  ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'].forEach(function (ev) {
    document.addEventListener(ev, reset, { passive: true });
  });

  function pad(n) { return n < 10 ? '0' + n : '' + n; }

  setInterval(function () {
    var left = Math.max(0, deadline - Date.now());
    if (timerEl) {
      var up = baseElapsed + Math.floor((Date.now() - loadedAt) / 1000);
      var h = Math.floor(up / 3600), m = Math.floor((up % 3600) / 60), s = up % 60;
      timerEl.textContent = (h ? h + ':' + pad(m) : pad(m)) + ':' + pad(s);
      timerEl.classList.toggle('soon', left <= 30000);
    }
    if (left <= 0 && form) {
      form.submit();
    }
  }, 1000);
})();
