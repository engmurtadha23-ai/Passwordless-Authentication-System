"""يشغّل الاختبارات الأمنية ويكتب تقريراً موثّقاً بالعربية: SECURITY_TESTS.md
التشغيل من مجلد المشروع:  python tools/security_report.py"""
import datetime
import io
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

import tests.test_security as ts  # noqa: E402

suite = unittest.defaultTestLoader.loadTestsFromModule(ts)
rows = []


def walk(s):
    for t in s:
        if isinstance(t, unittest.TestSuite):
            walk(t)
        else:
            rows.append(t)


walk(suite)                     # نجمع الاختبارات قبل التشغيل (unittest يفرّغ الـsuite بعده)
stream = io.StringIO()
result = unittest.TextTestRunner(stream=stream, verbosity=0).run(suite)
failed = {t.id() for t, _ in result.failures + result.errors}

groups = {'AuthenticationAttacks': 'أولاً: هجمات المصادقة (الدخول والجلسات)',
          'InjectionAttacks': 'ثانياً: هجمات الحقن والمحتوى',
          'AccessControlAttacks': 'ثالثاً: التحكم بالوصول (الصلاحيات)',
          'DataProtection': 'رابعاً: حماية البيانات والخدمة',
          'AccountAbuseAttacks': 'خامساً: إساءة استخدام الحساب (الأقفال والجلسات)',
          'ExtensionApiAttacks': 'سادساً: واجهة إضافة Chrome (التوكنات)',
          'AccountDeletion': 'سابعاً: حذف الحساب',
          'ExtraFeatures': 'ثامناً: المشاركة بروابط لمرة واحدة والتصدير ودرجة الأمان',
          'PwaTests': 'تاسعاً: التثبيت كتطبيق (PWA)',
          'QrLoginAttacks': 'عاشراً: الدخول بـ QR من الموبايل',
          'BiometricToggle': 'حادي عشر: تفعيل/إيقاف الدخول بالبصمة والوجه'}
by_group = {}
for t in rows:
    doc = (t._testMethodDoc or '').strip().splitlines()[0]
    parts = [p.strip() for p in doc.split('|')]
    if len(parts) != 3:
        continue
    status = '❌ فشل' if t.id() in failed else '✅ نجح'
    by_group.setdefault(type(t).__name__, []).append((parts[0], parts[1], parts[2], status))

total = sum(len(v) for v in by_group.values())
passed = total - len(failed)
out = [f'''# تقرير الاختبارات الأمنية

**المشروع:** نظام المصادقة بدون كلمة مرور (Passwordless Authentication System)
**تاريخ التشغيل:** {datetime.date.today().isoformat()}
**النتيجة:** {passed} من {total} اختباراً نجح

كل اختبار يمثّل **هجوماً حقيقياً** ينفّذه الاختبار على نسخة تجريبية من النظام (بقاعدة بيانات مؤقتة وحسابات تجريبية فقط)،
ثم يتحقق أن الدفاع المصمَّم يصدّه. الكود: `tests/test_security.py`، وإعادة توليد التقرير: `python tools/security_report.py`.

''']
for cls, title in groups.items():
    if cls not in by_group:
        continue
    out.append(f'## {title}\n')
    out.append('| الرقم | الهجوم | الدفاع المتوقع | النتيجة |\n|---|---|---|---|')
    for sid, attack, defense, status in sorted(by_group[cls]):
        out.append(f'| {sid} | {attack} | {defense} | {status} |')
    out.append('')
out.append('''## ثغرة اكتشفتها الاختبارات وتم إصلاحها

- **SEC-04 (إعادة استخدام جلسة قديمة):** عند أول تشغيل، كوكي الجلسة المسروق ظل يعمل حتى بعد تسجيل الخروج،
  لأن الجلسة كانت مخزّنة بالكوكي فقط (Stateless) وتنتهي بالوقت فقط.
- **الإصلاح:** جدول `UserSession` بالسيرفر. كل دخول يُنشئ معرّف جلسة عشوائي، ولا تُقبل الجلسة إلا إذا كان معرّفها موجوداً بالسيرفر.
  الخروج يحذفه، وتغيير كلمة المرور يطرد كل الأجهزة الأخرى (SEC-25).

## حدود معروفة (للشفافية)

1. تحديد المحاولات (Rate limiting) محفوظ بذاكرة السيرفر: يُصفَّر عند إعادة التشغيل، وغير مشترك بين أكثر من عملية. للإنتاج الكبير يُستبدل بـ Redis.
2. عند فشل رمز CSRF يُنهي النظام الجلسة احتياطياً (دفاع إضافي)، أي أن هجوم CSRF الفاشل قد يسجّل خروج الضحية فقط دون أي تنفيذ لعملية.
3. الكوكي `Secure` وترويسة HSTS تعملان عند النشر على HTTPS فقط (`PM_ORIGIN=https://...`)، وليس على localhost.
4. قفل الحساب (10 محاولات فاشلة → 15 دقيقة) يمكن استغلاله لإزعاج صاحب الحساب مؤقتاً؛ لذلك القفل يخص الدخول بكلمة المرور فقط، ويبقى الدخول بـ Passkey متاحاً.
4b. توفّر اسم المستخدم عند التسجيل ما زال يظهر (ضروري عملياً) ومحميّ بتحديد المحاولات فقط. الإيميل والهاتف لا يكشفان وجودهما.
4c. خلف وسيط (PythonAnywhere) يجب ضبط `PM_BEHIND_PROXY=1` ليُقرأ عنوان العميل الحقيقي؛ بدونه تُتجاهل ترويسة X-Forwarded-For.
5. الخزنة الآمنة (Zero-knowledge) مغطّاة باختبارات منفصلة في `tests/test_app.py` (فئة ZeroKnowledgeServerTests) واختبار متصفح E2E مع Passkey افتراضي؛ التشفير نفسه يتم داخل المتصفح.
6. هذه اختبارات آلية على مستوى التطبيق، وليست بديلاً عن اختبار اختراق (Penetration test) مستقل.
''')
open(os.path.join(ROOT, 'SECURITY_TESTS.md'), 'w', encoding='utf-8').write('\n'.join(out))
print(f'{passed}/{total} passed -> SECURITY_TESTS.md')
sys.exit(0 if not failed else 1)
