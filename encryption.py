import os

from cryptography.fernet import Fernet, InvalidToken

from config import FERNET_KEY_PATH


def load_or_create_key():
    """يقرأ مفتاح التشفير، أو ينشئ واحد جديد أول مرة."""
    if os.path.exists(FERNET_KEY_PATH):
        with open(FERNET_KEY_PATH, 'rb') as f:
            return f.read()

    key = Fernet.generate_key()
    with open(FERNET_KEY_PATH, 'wb') as f:
        f.write(key)
    try:
        os.chmod(FERNET_KEY_PATH, 0o600)
    except OSError:
        pass
    return key


cipher = Fernet(load_or_create_key())


def encrypt_password(plain_text):
    return cipher.encrypt(plain_text.encode('utf-8')).decode('utf-8')


def decrypt_password(encrypted_text):
    return cipher.decrypt(encrypted_text.encode('utf-8')).decode('utf-8')


def safe_decrypt(encrypted_text):
    """نفس decrypt_password لكن يرجع None بدل ما يوقف التطبيق لو فشل فك التشفير."""
    try:
        return decrypt_password(encrypted_text)
    except InvalidToken:
        return None
