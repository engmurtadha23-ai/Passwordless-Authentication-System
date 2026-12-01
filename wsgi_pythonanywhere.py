# ملف WSGI لموقع PythonAnywhere: انسخ محتواه كله داخل ملف WSGI الخاص بموقعك
# (غيّر murtadha باسم حسابك بالضبط بحروف صغيرة)
import os
import sys

USERNAME = 'passwordlessauth'
PROJECT = f'/home/{USERNAME}/Passwordless-Authentication-System'

os.environ['PM_BEHIND_PROXY'] = '1'      # PythonAnywhere يمرّر الطلبات عبر وسيط
os.environ['PM_RP_ID'] = f'{USERNAME}.pythonanywhere.com'
os.environ['PM_ORIGIN'] = f'https://{USERNAME}.pythonanywhere.com'
os.environ['PM_DATA_DIR'] = f'/home/{USERNAME}/pm_data'   # مجلد البيانات خارج الكود
os.makedirs(os.environ['PM_DATA_DIR'], exist_ok=True)

if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)

from app import app as application  # noqa: E402
