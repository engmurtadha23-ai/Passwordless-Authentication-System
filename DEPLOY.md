# نشر المشروع على PythonAnywhere (مجاني، HTTPS، نطاق حقيقي)

النتيجة: https://passwordlessauth.pythonanywhere.com

1. أنشئ حساب Beginner مجاني من pythonanywhere.com (اسم الحساب = اسم النطاق، اختاره بحروف صغيرة).
2. تبويب **Files** ← Upload a file: ارفع `Passwordless-Authentication-System.zip`.
3. تبويب **Consoles** ← Bash، ونفّذ:
   ```
   unzip Passwordless-Authentication-System.zip
   cd Passwordless-Authentication-System
   pip install --user -r requirements.txt
   ```
4. تبويب **Web** ← Add a new web app ← Manual configuration ← اختر Python 3.10 أو أحدث (الأحدث المتاح).
5. بنفس صفحة Web، بقسم **Code** اضغط على رابط **WSGI configuration file**، امسح كل محتواه، والصق محتوى `wsgi_pythonanywhere.py` وغيّر `YOURNAME` باسم حسابك.
6. بقسم **Static files** أضف: URL = `/static/` ، Directory = `/home/passwordlessauth/Passwordless-Authentication-System/static`
7. اضغط **Reload** الأخضر، وافتح `https://passwordlessauth.pythonanywhere.com`.

ملاحظات:
- بيانات الخزنة ومفاتيحها تنحفظ بمجلد `pm_data` (خارج الكود)؛ لا ترفعه لـ GitHub.
- الحساب المجاني يحتاج تضغط **Run until 3 months from today** بصفحة Web كل 3 أشهر حتى ما يتوقف.
- لا تستخدم كلمات مرور حقيقية مهمة؛ هذا عرض تخرج.
- الـ Passkey ينربط بالنطاق، فحساب localhost لا يشتغل هناك. سجّل حساب جديد.
