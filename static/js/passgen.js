// مولّد كلمات مرور باستخدام مولّد أرقام عشوائي آمن (CSPRNG) من المتصفح
(function () {
  'use strict';

  var SETS = {
    upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
    lower: 'abcdefghijkmnopqrstuvwxyz',
    digits: '23456789',
    symbols: '!@#$%^&*()-_=+[]{};:,.?'
  };

  // رقم عشوائي من 0 إلى max-1 بدون تحيّز (rejection sampling)
  function randomInt(max) {
    var limit = Math.floor(0x100000000 / max) * max;
    var buf = new Uint32Array(1);
    do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
    return buf[0] % max;
  }

  function generate(length, kinds) {
    var pool = '';
    var chars = [];
    kinds.forEach(function (k) {
      pool += SETS[k];
      chars.push(SETS[k][randomInt(SETS[k].length)]); // ضمان حرف واحد من كل نوع
    });
    while (chars.length < length) chars.push(pool[randomInt(pool.length)]);
    for (var i = chars.length - 1; i > 0; i--) { // خلط Fisher-Yates
      var j = randomInt(i + 1);
      var t = chars[i]; chars[i] = chars[j]; chars[j] = t;
    }
    return chars.join('');
  }

  var btn = document.getElementById('gen-btn');
  var lengthEl = document.getElementById('gen-length');
  var lengthVal = document.getElementById('gen-length-value');
  var target = document.getElementById('password');
  if (!btn || !lengthEl || !target) return;

  lengthEl.addEventListener('input', function () { lengthVal.textContent = lengthEl.value; });

  btn.addEventListener('click', function () {
    var kinds = ['upper', 'lower', 'digits', 'symbols'].filter(function (k) {
      return document.getElementById('gen-' + k).checked;
    });
    if (!kinds.length) { alert('اختر نوع واحد على الأقل.'); return; }
    var len = Math.max(parseInt(lengthEl.value, 10), kinds.length);
    target.value = generate(len, kinds);
    target.type = 'text';
    var toggle = document.querySelector('[data-toggle-target="password"]');
    if (toggle) toggle.textContent = 'إخفاء';
    target.dispatchEvent(new Event('input'));
  });
})();
