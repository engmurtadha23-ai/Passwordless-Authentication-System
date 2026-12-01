"""رموز TOTP حسب RFC 6238 (SHA-1)، وقراءة روابط otpauth://."""
import base64
import binascii
import hashlib
import hmac
import struct
import time
from urllib.parse import parse_qs, unquote, urlparse


def clean_secret(raw):
    """يطبّع سر Base32 (يشيل المسافات والشرطات) ويتأكد أنه صالح. يرجع None إذا غير صالح."""
    s = ''.join(raw.split()).replace('-', '').upper().rstrip('=')
    if len(s) < 16:
        return None
    try:
        base64.b32decode(s + '=' * (-len(s) % 8))
    except (binascii.Error, ValueError):
        return None
    return s


def code_at(secret, timestamp, digits=6, period=30):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    counter = struct.pack('>Q', int(timestamp) // period)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def current_code(secret, digits=6, period=30, now=None):
    now = time.time() if now is None else now
    return code_at(secret, now, digits, period), period - int(now) % period


def parse_otpauth(uri):
    """otpauth://totp/Issuer:account?secret=...&issuer=... -> dict أو None."""
    try:
        u = urlparse(uri.strip())
    except ValueError:
        return None
    if u.scheme != 'otpauth' or u.netloc.lower() != 'totp':
        return None
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    label = unquote(u.path.lstrip('/'))
    issuer, _, account = label.partition(':')
    if not account:
        issuer, account = q.get('issuer', ''), label
    issuer = q.get('issuer') or issuer
    secret = clean_secret(q.get('secret', ''))
    if not secret:
        return None
    digits = int(q.get('digits', 6)) if q.get('digits', '6').isdigit() else 6
    period = int(q.get('period', 30)) if q.get('period', '30').isdigit() else 30
    if digits not in (6, 7, 8) or not 15 <= period <= 120:
        return None
    return {'issuer': (issuer or 'TOTP').strip(), 'account': account.strip(), 'secret': secret,
            'digits': digits, 'period': period}
