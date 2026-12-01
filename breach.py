import hashlib

import requests


def check_password_breach(password):
    """يرجع عدد مرات ظهور كلمة المرور بالتسريبات (0 = سليمة، None = تعذر الفحص).

    نستخدم طريقة k-anonymity: نرسل أول 5 حروف فقط من SHA-1 للكلمة،
    والمقارنة النهائية تصير على جهازنا، فكلمة المرور ما تطلع من الجهاز أبداً.
    """
    sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        response = requests.get(
            f'https://api.pwnedpasswords.com/range/{prefix}',
            headers={'Add-Padding': 'true'},
            timeout=10
        )
        response.raise_for_status()
    except requests.RequestException:
        return None

    for line in response.text.splitlines():
        if ':' not in line:
            continue
        hash_suffix, count = line.strip().split(':')
        if hash_suffix == suffix:
            return int(count)

    return 0


def fetch_range(prefix):
    """يرجع نص نتائج HIBP لبادئة SHA-1 من 5 حروف (يستخدمه المتصفح بالخزنة صفر-المعرفة)."""
    try:
        response = requests.get(f'https://api.pwnedpasswords.com/range/{prefix}',
                                headers={'Add-Padding': 'true'}, timeout=10)
        response.raise_for_status()
    except requests.RequestException:
        return None
    return response.text
