"""تحليل صحة كلمات المرور: ضعيفة، مكررة، قديمة. (التسريب يُفحص من المتصفح عبر /check-breach)."""
import re
from datetime import timedelta

COMMON = ['password', '12345678', '123456789', 'qwerty', 'qwertyui', 'iloveyou', 'admin123',
          'letmein', 'welcome', 'abc12345', 'password1', '11111111', '00000000', 'iraq1234', 'baghdad']
OLD_DAYS = 365
PENALTY = {'weak': 40, 'reused': 30, 'old': 15, 'leaked': 50}


def strength_level(pw):
    """نفس خوارزمية static/js/strength.js (0 = ضعيفة جداً ... 4 = قوية جداً)."""
    if not pw:
        return 0
    s = 0
    if len(pw) >= 8:
        s += 1
    if len(pw) >= 12:
        s += 1
    if len(pw) >= 16:
        s += 1
    classes = sum(bool(re.search(p, pw)) for p in ('[a-z]', '[A-Z]', '[0-9]', '[^A-Za-z0-9]'))
    if classes >= 3:
        s += 1
    if classes == 4 and len(pw) >= 12:
        s += 1
    if re.fullmatch(r'(.)\1+', pw) or re.search(r'(.)\1{3,}', pw):
        s -= 1
    low = pw.lower()
    if any(c in low for c in COMMON):
        s = min(s, 1)
    if len(pw) < 8:
        s = min(s, 1)
    s = max(0, min(4, s - (1 if s > 0 else 0) + (1 if s >= 5 else 0)))
    return s


def entry_score(issues):
    return max(0, 100 - sum(PENALTY[i] for i in issues))


def analyze(entries, decrypt, now):
    """entries: كائنات Password. decrypt: دالة تفك التشفير (ترجع None عند الفشل)."""
    plains = {e.id: decrypt(e.encrypted_password) for e in entries}
    groups = {}
    for e in entries:
        if plains[e.id]:
            groups.setdefault(plains[e.id], []).append(e)

    rows = []
    for e in entries:
        pw = plains[e.id]
        issues = []
        if pw is not None and strength_level(pw) <= 1:
            issues.append('weak')
        mates = [o.site_name for o in groups.get(pw, []) if o.id != e.id] if pw else []
        if mates:
            issues.append('reused')
        stamp = e.updated_at or e.created_at
        if stamp and now - stamp > timedelta(days=OLD_DAYS):
            issues.append('old')
        rows.append({'entry': e, 'issues': issues, 'mates': mates, 'score': entry_score(issues),
                     'undecryptable': pw is None})

    total = len(rows)
    counts = {k: sum(k in r['issues'] for r in rows) for k in ('weak', 'reused', 'old')}
    score = round(sum(r['score'] for r in rows) / total) if total else 100
    return {'rows': rows, 'total': total, 'counts': counts, 'score': score}
