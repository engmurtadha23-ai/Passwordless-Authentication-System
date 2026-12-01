import os

# مجلد المشروع (المكان اللي فيه هذا الملف)
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# مجلد البيانات: افتراضياً نفس مجلد المشروع، ويمكن تغييره بمتغير بيئة (يستخدمه ملف الاختبارات)
DATA_DIR = os.environ.get('PM_DATA_DIR', BASE_DIR)
os.makedirs(DATA_DIR, exist_ok=True)

DATABASE_PATH = os.path.join(DATA_DIR, 'passwords.db')

# مفتاح تشفير كلمات المرور المخزنة (Fernet / AES). لو انفقد، ما تنفك كلمات المرور القديمة!
FERNET_KEY_PATH = os.path.join(DATA_DIR, 'secret.key')

# المفتاح السري لجلسات Flask (يتولد تلقائياً أول مرة)
FLASK_SECRET_PATH = os.path.join(DATA_DIR, 'app_secret.key')
