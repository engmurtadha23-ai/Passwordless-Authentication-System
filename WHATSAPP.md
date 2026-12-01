# توثيق الرقم عبر واتساب (اختياري)

افتراضياً يشتغل **وضع العرض**: الرمز يظهر بنافذة السيرفر (cmd) ولا يُرسل لأحد.
للإرسال الحقيقي على واتساب:

1. سوّ حساب على developers.facebook.com وأنشئ تطبيق (نوع Business) وأضف منتج **WhatsApp**.
2. من WhatsApp ← API Setup خذ **Phone Number ID** و**Access Token** (التجريبي ينتهي بعد 24 ساعة؛ للدائم أنشئ System User Token).
3. أضف أرقام الاختبار (حتى 5) تحت «To» وفعّلها بالرمز اللي يوصلها.
4. أنشئ قالب رسالة من نوع **Authentication** باسم `verification_code` ولغة العربية (ar) وانتظر الموافقة. (أو غيّر الاسم بـ WA_TEMPLATE).
5. أنشئ ملف باسم `wa_config.bat` بجانب `run_app.bat`:
   ```
   set WA_PHONE_ID=رقمك_هنا
   set WA_TOKEN=التوكن_هنا
   set WA_TEMPLATE=verification_code
   set WA_LANG=ar
   set WA_AUTH_TEMPLATE=1
   ```
6. شغّل `run_app.bat` وافتح صفحة الأمان ← «توثيق الرقم عبر واتساب».

ملاحظات: التوكن سري (لا ترفعه على GitHub؛ `wa_config.bat` موجود بـ .gitignore). إذا فشل الإرسال تطلع رسالة الخطأ من واتساب بالصفحة.
