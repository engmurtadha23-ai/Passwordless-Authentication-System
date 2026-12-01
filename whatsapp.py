"""إرسال رمز التحقق عبر WhatsApp Cloud API (Meta).

الإعداد بمتغيرات البيئة (لا تكتبها بالكود ولا ترفعها على GitHub):
  WA_PHONE_ID   معرّف رقم واتساب Business (Phone Number ID)
  WA_TOKEN      Access Token
  WA_TEMPLATE   اسم قالب الرسالة المعتمد (الافتراضي: verification_code)
  WA_LANG       لغة القالب (الافتراضي: ar)
  WA_AUTH_TEMPLATE=1  إذا القالب من نوع Authentication (فيه زر نسخ الرمز)

بدون WA_PHONE_ID وWA_TOKEN يشتغل «وضع العرض»: الرمز يظهر بنافذة السيرفر فقط ولا يُرسل لأحد.
"""
import os

import requests

API = 'https://graph.facebook.com/v21.0/{pid}/messages'


def configured():
    return bool(os.environ.get('WA_PHONE_ID') and os.environ.get('WA_TOKEN'))


def build_payload(phone, code):
    """phone بصيغة +9647701234567 -> يُرسل بدون +."""
    components = [{'type': 'body', 'parameters': [{'type': 'text', 'text': code}]}]
    if os.environ.get('WA_AUTH_TEMPLATE') == '1':
        components.append({'type': 'button', 'sub_type': 'url', 'index': '0',
                           'parameters': [{'type': 'text', 'text': code}]})
    return {
        'messaging_product': 'whatsapp',
        'to': phone.lstrip('+'),
        'type': 'template',
        'template': {
            'name': os.environ.get('WA_TEMPLATE', 'verification_code'),
            'language': {'code': os.environ.get('WA_LANG', 'ar')},
            'components': components,
        },
    }


def send_code(phone, code):
    """يرجع ('sent' | 'demo' | 'error', تفاصيل)."""
    if not configured():
        print(f'[DEMO WhatsApp] رمز التحقق للرقم {phone}: {code}', flush=True)
        return 'demo', 'وضع العرض'
    try:
        r = requests.post(API.format(pid=os.environ['WA_PHONE_ID']), json=build_payload(phone, code),
                          headers={'Authorization': 'Bearer ' + os.environ['WA_TOKEN']}, timeout=15)
    except requests.RequestException:
        return 'error', 'تعذر الاتصال بواتساب'
    if r.status_code >= 400:
        try:
            msg = r.json().get('error', {}).get('message', '')
        except ValueError:
            msg = ''
        return 'error', f'رفض واتساب الطلب ({r.status_code}). {msg}'[:200]
    return 'sent', 'تم الإرسال'
