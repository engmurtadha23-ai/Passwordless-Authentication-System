"""نسخة احتياطية مشفّرة بكلمة سر: PBKDF2-SHA256 لاشتقاق المفتاح + Fernet (AES + HMAC)."""
import base64
import json
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = 'passwordless-auth-backup'
VERSION = 1
ITERATIONS = 600_000


class BackupError(Exception):
    pass


def _key(password, salt, iterations):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return base64.urlsafe_b64encode(kdf.derive(password.encode('utf-8')))


def seal(payload, password):
    salt = os.urandom(16)
    token = Fernet(_key(password, salt, ITERATIONS)).encrypt(json.dumps(payload, ensure_ascii=False).encode('utf-8'))
    return json.dumps({'format': MAGIC, 'version': VERSION, 'iterations': ITERATIONS,
                       'salt': base64.b64encode(salt).decode(), 'data': token.decode()})


def unseal(blob, password):
    try:
        env = json.loads(blob)
        if env.get('format') != MAGIC or env.get('version') != VERSION:
            raise ValueError
        iterations = int(env['iterations'])
        if not 100_000 <= iterations <= 2_000_000:
            raise ValueError
        salt = base64.b64decode(env['salt'])
        token = env['data'].encode()
    except (ValueError, KeyError, TypeError, AttributeError):
        raise BackupError('الملف ليس نسخة احتياطية صالحة.')
    try:
        raw = Fernet(_key(password, salt, iterations)).decrypt(token)
        return json.loads(raw)
    except (InvalidToken, ValueError):
        raise BackupError('كلمة سر النسخة غير صحيحة أو الملف تالف.')
