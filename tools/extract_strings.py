"""يستخرج كل النصوص العربية من القوالب وملفات بايثون وJS إلى i18n_data/_keys.json
(يُستخدم لتحديث الترجمات: شغّله ثم أكمل الترجمات الناقصة)."""
import ast
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from i18n import ARABIC, norm  # noqa: E402

EXCLUDE_TEXT = {'العربية'}          # اسم اللغة لا يُترجم
keys = {}


def add(text, src):
    text = norm(text.replace('\x00', ' '))
    if text and ARABIC.search(text) and text not in EXCLUDE_TEXT:
        keys.setdefault(text, set()).add(src)


# ---- القوالب
JINJA_STR = re.compile(r"""(['"])((?:\\.|(?!\1).)*?)\1""")
for path in sorted(glob.glob(os.path.join(ROOT, 'templates', '*.html'))):
    name = os.path.basename(path)
    s = open(path, encoding='utf-8').read()
    s = re.sub(r'\{#.*?#\}', '', s, flags=re.S)

    def block(m):
        for lit in JINJA_STR.finditer(m.group(0)):
            add(lit.group(2), name)
        g = m.group(0)
        return '{}' if g.startswith('{{') and not re.match(r'\{\{\s*icon\(', g) else '\x00'
    s = re.sub(r'\{\{.*?\}\}|\{%.*?%\}', block, s, flags=re.S)
    for tok in re.finditer(r'<!--.*?-->|<[^>]*>|[^<]+', s, flags=re.S):
        t = tok.group(0)
        if t.startswith('<!--'):
            continue
        if t.startswith('<'):
            for a in re.finditer(r'="([^"]*)"', t):
                add(a.group(1), name)
        else:
            for part in t.split('\x00'):
                add(part, name)

# ---- بايثون
class V(ast.NodeVisitor):
    def __init__(self, name):
        self.name = name

    def visit_JoinedStr(self, node):
        out = ''
        for v in node.values:
            out += v.value if isinstance(v, ast.Constant) else '{}'
        add(out, self.name)

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            add(node.value, self.name)

    def _body(self, node):
        body = node.body
        if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], 'value', None), ast.Constant):
            body = body[1:]                     # نتجاهل الـ docstring
        for stmt in body:
            self.visit(stmt)

    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = visit_Module = _body


for path in sorted(glob.glob(os.path.join(ROOT, '*.py'))):
    name = os.path.basename(path)
    if name in ('wsgi_pythonanywhere.py', 'config.py', 'i18n.py'):
        continue
    V(name).visit(ast.parse(open(path, encoding='utf-8').read()))

# ---- JavaScript
JS_LIT = re.compile(r'(["\'`])((?:\\.|(?!\1)[^\\\n])*)\1')
for path in sorted(glob.glob(os.path.join(ROOT, 'static', 'js', '*.js'))):
    name = os.path.basename(path)
    for line in open(path, encoding='utf-8'):
        for m in JS_LIT.finditer(line):
            q, body = m.group(1), m.group(2)
            body = body.replace('\\' + q, q)
            body = re.sub(r'\$\{[^}]*\}', '{}', body)
            add(body, name)

out = {k: sorted(v) for k, v in sorted(keys.items())}
with open(os.path.join(ROOT, 'i18n_data', '_keys.json'), 'w', encoding='utf-8') as fh:
    json.dump(out, fh, ensure_ascii=False, indent=1)
print(len(out), 'keys')
