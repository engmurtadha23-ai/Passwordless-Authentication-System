"""نظام تعدد اللغات.

النصوص الأصلية بالمشروع عربية، وتُستخدم كمفاتيح. القواميس بمجلد i18n_data/<lang>.json
(المفتاح = النص العربي، القيمة = الترجمة). التبديل يتم بعد توليد الصفحة (HTML) وملفات JS وردود JSON،
فلا نحتاج نغيّر القوالب. المفاتيح اللي فيها {} هي نصوص فيها قيم متغيرة (أرقام، أسماء).
"""
import html as htmllib
import json
import os
import re
from urllib.parse import urlparse

from flask import abort, jsonify, redirect, request, url_for

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE, 'i18n_data')

# code: (الاسم بلغته، الاتجاه)
LANGS = {
    'ar': ('العربية', 'rtl'),
    'en': ('English', 'ltr'),
    'zh': ('中文', 'ltr'),
}
DEFAULT_LANG = 'ar'
COOKIE = 'lang'
ARABIC = re.compile(r'[؀-ۿ]')
_cache = {}


def norm(s):
    return ' '.join(s.split())


def load(lang):
    """يرجع (exact, patterns) للغة."""
    if lang in _cache:
        return _cache[lang]
    exact, patterns = {}, []
    path = os.path.join(DATA_DIR, f'{lang}.json')
    if os.path.exists(path):
        with open(path, encoding='utf-8') as fh:
            data = json.load(fh)
        for key, value in data.items():
            if not value:
                continue
            if '{}' in key:
                parts = [re.escape(p) for p in key.split('{}')]
                patterns.append((len(key), re.compile('^' + '(.*?)'.join(parts) + '$', re.S), value))
            else:
                exact[key] = value
        patterns.sort(key=lambda p: -p[0])
    _cache[lang] = (exact, patterns)
    return _cache[lang]


def fill(template, groups):
    """يعوّض {} أو {0} {1} بالقيم الأصلية."""
    if re.search(r'\{\d+\}', template):
        return re.sub(r'\{(\d+)\}', lambda m: groups[int(m.group(1))] if int(m.group(1)) < len(groups) else '', template)
    it = iter(groups)
    return re.sub(r'\{\}', lambda m: next(it, ''), template)


def translate_text(text, lang):
    """يترجم نصاً كاملاً (تطابق تام أو نمط). إذا ما لقى ترجمة يرجع None."""
    if lang == DEFAULT_LANG or not ARABIC.search(text):
        return None
    exact, patterns = load(lang)
    key = norm(text)
    if key in exact:
        return exact[key]
    for _, rx, value in patterns:
        m = rx.match(key)
        if m:
            return fill(value, list(m.groups()))
    for sep in (' | ', ' · '):            # نصوص مركّبة مثل «العنوان | اسم النظام»
        if sep in key:
            parts = key.split(sep)
            done = [translate_text(p, lang) if ARABIC.search(p) else p for p in parts]
            if any(d is not None for d, p in zip(done, parts) if ARABIC.search(p)):
                return sep.join(d if d is not None else p for d, p in zip(done, parts))
    return None


_TOKEN = re.compile(r'<!--.*?-->|<[^>]*>|[^<]+', re.S)
_ATTR = re.compile(r'(\s[\w:.-]+=")([^"]*)(")')
_SKIP = re.compile(r'(<(script|style)\b.*?</\2>)', re.S | re.I)


def _tag(tag, lang):
    def sub(m):
        val = m.group(2)
        if not ARABIC.search(val):
            return m.group(0)
        out = translate_text(htmllib.unescape(val), lang)
        return m.group(1) + (htmllib.escape(out, quote=True) if out else val) + m.group(3)
    return _ATTR.sub(sub, tag)


def translate_html(doc, lang):
    pieces = _SKIP.split(doc)
    result = []
    i = 0
    while i < len(pieces):
        piece = pieces[i]
        if i % 3 == 1:                  # كتلة script/style كاملة: نتركها
            result.append(piece)
            i += 2                      # نتخطى مجموعة الاسم الداخلية
            continue
        if i % 3 == 2:
            i += 1
            continue
        for m in _TOKEN.finditer(piece):
            tok = m.group(0)
            if tok.startswith('<!--'):
                result.append(tok)
            elif tok.startswith('<'):
                result.append(_tag(tok, lang) if ARABIC.search(tok) else tok)
            elif ARABIC.search(tok):
                lead = tok[:len(tok) - len(tok.lstrip())]
                trail = tok[len(tok.rstrip()):]
                out = translate_text(htmllib.unescape(tok.strip()), lang)
                result.append(lead + htmllib.escape(out, quote=False) + trail if out else tok)
            else:
                result.append(tok)
        i += 1
    return ''.join(result)


_JS_LIT = re.compile(r'(["\'`])((?:\\.|(?!\1)[^\\\n])*)\1')


def translate_js(src, lang):
    def sub(m):
        q, body = m.group(1), m.group(2)
        if not ARABIC.search(body):
            return m.group(0)
        raw = body.replace('\\' + q, q)
        out = translate_text(raw, lang)
        if not out:
            return m.group(0)
        out = raw[:len(raw) - len(raw.lstrip())] + out + raw[len(raw.rstrip()):]
        out = out.replace('\\', '\\\\').replace(q, '\\' + q).replace('\n', '\\n')
        # رجّع ${...} الأصلية: الترجمة تحتويها من التعويض
        return q + out + q
    return _JS_LIT.sub(sub, src)


def translate_json(value, lang):
    if isinstance(value, str):
        return translate_text(value, lang) or value
    if isinstance(value, list):
        return [translate_json(v, lang) for v in value]
    if isinstance(value, dict):
        return {k: translate_json(v, lang) for k, v in value.items()}
    return value


def init_i18n(app):
    def get_lang():
        code = request.cookies.get(COOKIE)
        return code if code in LANGS else DEFAULT_LANG

    @app.context_processor
    def i18n_context():
        lang = get_lang()
        return dict(lang=lang, lang_dir=LANGS[lang][1], LANGS=LANGS)

    @app.route('/lang/<code>')
    def set_lang(code):
        if code not in LANGS:
            abort(404)
        target = url_for('home')
        ref = urlparse(request.referrer or '')
        if ref.netloc == request.host and ref.path and not ref.path.startswith('/lang/'):
            target = ref.path + (('?' + ref.query) if ref.query else '')
        resp = redirect(target)
        resp.set_cookie(COOKIE, code, max_age=365 * 24 * 3600, samesite='Lax',
                        secure=bool(app.config.get('SESSION_COOKIE_SECURE')))
        return resp

    @app.after_request
    def translate_response(resp):
        lang = get_lang()
        if request.path.endswith('.js'):
            resp.headers['Cache-Control'] = 'no-store'      # نفس الرابط يختلف حسب اللغة
        if lang == DEFAULT_LANG or resp.status_code in (204, 301, 302, 303, 304, 307, 308):
            return resp
        mime = resp.mimetype
        if mime == 'text/html':
            resp.set_data(translate_html(resp.get_data(as_text=True), lang))
        elif mime in ('text/javascript', 'application/javascript'):
            resp.direct_passthrough = False
            resp.set_data(translate_js(resp.get_data(as_text=True), lang))
            resp.headers.pop('ETag', None)
        elif mime == 'application/json':
            try:
                data = json.loads(resp.get_data(as_text=True))
            except ValueError:
                return resp
            resp.set_data(json.dumps(translate_json(data, lang), ensure_ascii=False))
        return resp
