// لوحة صحة كلمات المرور: الفحص المحلي جاهز من السيرفر، والتسريب يُفحص هنا واحدة واحدة
(function () {
  'use strict';
  var box = document.getElementById('health');
  if (!box) return;
  var rows = Array.prototype.slice.call(document.querySelectorAll('#issues li'));
  var scoreEl = document.getElementById('score');
  var ring = document.getElementById('ring');
  var status = document.getElementById('scan-status');
  var btn = document.getElementById('scan-btn');
  var leakedEl = document.getElementById('leaked-count');
  var leaked = {};

  function colorFor(n) { return n >= 80 ? '#22c55e' : n >= 50 ? '#eab308' : '#dc2626'; }

  function render() {
    var sum = 0;
    rows.forEach(function (li) {
      var s = parseInt(li.getAttribute('data-base'), 10);
      if (leaked[li.getAttribute('data-id')]) s = Math.max(0, s - 50);
      sum += s;
    });
    var score = Math.round(sum / rows.length);
    scoreEl.textContent = score;
    ring.style.setProperty('--pct', score);
    ring.style.setProperty('--ring', colorFor(score));
  }

  async function scan() {
    btn.disabled = true;
    var done = 0, failed = 0;
    leaked = {};
    for (var i = 0; i < rows.length; i++) {
      var li = rows[i];
      status.textContent = 'جاري الفحص ' + (i + 1) + ' من ' + rows.length + '...';
      var r = await window.postJSON(li.getAttribute('data-check-url'));
      if (r.status === 'leaked') {
        leaked[li.getAttribute('data-id')] = true;
        li.querySelector('.tag.leaked').classList.remove('hidden');
      } else if (r.status !== 'safe') {
        failed++;
        if (r._status === 429) { status.textContent = 'طلبات كثيرة، انتظر دقيقة وكرر الفحص.'; break; }
      }
      done++;
      leakedEl.textContent = Object.keys(leaked).length;
      render();
    }
    if (failed) status.textContent = 'اكتمل الفحص مع ' + failed + ' كلمة تعذر فحصها (تأكد من الإنترنت).';
    else if (done === rows.length) status.textContent = 'اكتمل فحص ' + done + ' كلمة مرور.';
    btn.disabled = false;
  }

  btn.addEventListener('click', scan);
  render();
})();
