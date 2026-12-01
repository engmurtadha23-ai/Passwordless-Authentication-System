'use strict';
// واجهة الإضافة. لا تعبئ شيئاً إلا بنقرتك على «تعبئة». التوكن يُحفظ محلياً بمتصفحك فقط.
const $ = (id) => document.getElementById(id);

function say(text, ok) {
  const m = $('msg');
  m.textContent = text || '';
  m.className = ok ? 'msg ok' : 'msg';
}

function cleanServer(value) {
  try {
    const u = new URL(value.trim());
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(u.hostname))) return null;
    return u.origin;
  } catch (e) { return null; }
}

function secureOrigin(urlText) {
  try {
    const u = new URL(urlText);
    if (u.protocol === 'https:') return u.origin;
    if (u.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(u.hostname)) return u.origin;
  } catch (e) { /* رابط غير صالح */ }
  return null;
}

async function api(cfg, path) {
  const res = await fetch(cfg.server + path, {
    headers: { Authorization: 'Bearer ' + cfg.token },
    credentials: 'omit',
    cache: 'no-store',
  });
  let data = {};
  try { data = await res.json(); } catch (e) { /* رد غير JSON */ }
  if (!res.ok) throw new Error(data.error || 'تعذر الاتصال بالموقع (' + res.status + ').');
  return data;
}

// تُنفَّذ داخل صفحة الموقع بنقرة المستخدم فقط. تعبّي أول نموذج دخول ظاهر.
function fillForm(username, password) {
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && !el.disabled && !el.readOnly;
  };
  const setValue = (el, value) => {
    const proto = Object.getPrototypeOf(el);
    const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const textSel = 'input:not([type]), input[type=text], input[type=email], input[type=tel]';
  const pw = Array.from(document.querySelectorAll('input[type=password]')).find(visible);
  const scope = pw && pw.form ? pw.form : document;
  const candidates = Array.from(scope.querySelectorAll(textSel)).filter(visible);
  let user = null;
  if (pw) {
    const before = candidates.filter((el) => el.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING);
    user = before.length ? before[before.length - 1] : null;
  } else {
    user = candidates.find((el) => /user|email|login|mail|name/i.test(el.name + ' ' + el.id + ' ' + el.autocomplete)) || null;
  }
  if (user) setValue(user, username);
  if (pw) setValue(pw, password);
  return { user: !!user, password: !!pw };
}

async function showMain(cfg) {
  $('setup').hidden = true;
  $('main').hidden = false;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const origin = tab && tab.url ? secureOrigin(tab.url) : null;
  if (!origin) {
    $('site').textContent = '';
    $('empty').hidden = false;
    $('empty').textContent = 'التعبئة تعمل فقط على صفحات HTTPS (أو localhost للتجربة).';
    return;
  }
  const host = new URL(origin).hostname;
  $('site').textContent = host;
  try {
    const { items } = await api(cfg, '/api/ext/match?host=' + encodeURIComponent(host));
    $('empty').hidden = items.length > 0;
    const list = $('items');
    list.textContent = '';
    for (const it of items) {
      const li = document.createElement('li');
      const who = document.createElement('div');
      who.className = 'who';
      const name = document.createElement('b');
      name.textContent = it.site_name;
      const user = document.createElement('span');
      user.textContent = it.site_username;
      who.append(name, user);
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = 'تعبئة';
      btn.addEventListener('click', () => fill(cfg, tab, origin, it.id, btn));
      li.append(who, btn);
      list.append(li);
    }
  } catch (e) { say(e.message); }
}

async function fill(cfg, tab, origin, id, btn) {
  btn.disabled = true;
  say('');
  try {
    const secret = await api(cfg, '/api/ext/secret/' + id + '?origin=' + encodeURIComponent(origin));
    const [res] = await chrome.scripting.executeScript({
      target: { tabId: tab.id }, func: fillForm, args: [secret.username, secret.password],
    });
    const r = res && res.result;
    if (r && r.password) { say('تمت التعبئة.', true); setTimeout(() => window.close(), 700); }
    else if (r && r.user) say('عُبّئ اسم المستخدم فقط. كمّل للخطوة التالية وافتح الإضافة مرة ثانية.', true);
    else say('ما لقيت حقول دخول بهذه الصفحة.');
  } catch (e) { say(e.message); }
  btn.disabled = false;
}

$('save').addEventListener('click', async () => {
  const server = cleanServer($('server').value);
  const token = $('token').value.trim();
  if (!server) return say('عنوان الموقع لازم يبدأ بـ https:// (أو http://localhost للتجربة).');
  if (!token.startsWith('pmx_')) return say('التوكن غير صحيح. انسخه كاملاً من صفحة الإعدادات.');
  const granted = await chrome.permissions.request({ origins: [server + '/*'] });
  if (!granted) return say('لازم تسمح للإضافة بالاتصال بموقعك.');
  try {
    const cfg = { server, token };
    await api(cfg, '/api/ext/ping');
    await chrome.storage.local.set({ cfg });
    say('تم الربط.', true);
    $('token').value = '';
    showMain(cfg);
  } catch (e) { say(e.message); }
});

$('unlink').addEventListener('click', async () => {
  await chrome.storage.local.remove('cfg');
  $('main').hidden = true;
  $('setup').hidden = false;
  say('تم فصل الإضافة. ألغِ التوكن من الموقع أيضاً.', true);
});

(async () => {
  const { cfg } = await chrome.storage.local.get('cfg');
  if (cfg && cfg.server && cfg.token) showMain(cfg); else $('setup').hidden = false;
})();
