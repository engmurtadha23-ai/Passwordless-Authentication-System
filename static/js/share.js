// نسخ قيمة حقل بزر data-copy="#selector"
(function () {
  'use strict';
  document.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-copy]');
    if (!btn) { return; }
    var el = document.querySelector(btn.getAttribute('data-copy'));
    if (!el) { return; }
    var text = el.value || el.textContent;
    var done = function () { var old = btn.textContent; btn.textContent = 'تم النسخ ✓'; setTimeout(function () { btn.textContent = old; }, 1500); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { el.select(); });
    } else { el.select(); }
  });
})();
