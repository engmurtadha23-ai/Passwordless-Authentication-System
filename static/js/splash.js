(function () {
  'use strict';
  var TARGET = '/';
  var MIN_MS = 3200;       // أقل مدة لعرض الشاشة
  var GIVE_UP_MS = 45000;  // إذا السيرفر ما اشتغل
  var started = Date.now();
  var fill = document.getElementById('fill');
  var status = document.getElementById('status');

  var box = document.getElementById('particles');
  for (var i = 0; i < 18; i++) {
    var s = document.createElement('span');
    s.style.left = (5 + Math.random() * 90) + 'vw';
    s.style.top = (55 + Math.random() * 40) + 'vh';
    s.style.animationDelay = (Math.random() * 5) + 's';
    s.style.animationDuration = (4 + Math.random() * 4) + 's';
    box.appendChild(s);
  }

  var ready = false, left = false;

  function progress() {
    var t = Date.now() - started;
    var pct = ready ? Math.min(100, (t / MIN_MS) * 100) : Math.min(92, (t / MIN_MS) * 92);
    fill.style.width = pct + '%';
    if (!left && ready && t >= MIN_MS) {
      left = true;
      fill.style.width = '100%';
      status.textContent = 'جاهز';
      document.body.classList.add('leaving');
      setTimeout(function () { location.replace(TARGET); }, 480);
      return;
    }
    if (!ready && t > GIVE_UP_MS) {
      status.className = 'status err';
      status.textContent = 'تعذر الاتصال بالسيرفر. تأكد أن نافذة الـ cmd شغالة.';
      return;
    }
    requestAnimationFrame(progress);
  }

  ready = true;
  requestAnimationFrame(progress);
})();
