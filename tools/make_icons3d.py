"""يولّد أيقونات 3D (SVG) في static/img/icons3d/ — شغّله: python tools/make_icons3d.py"""
import math, os

OUT = os.path.join(os.path.dirname(__file__), "..", "static", "img", "icons3d")

DEFS = """
<defs>
 <linearGradient id="metal" x1="0" y1="0" x2="1" y2="1">
  <stop offset="0" stop-color="#f4f7fc"/><stop offset=".32" stop-color="#b9c3d6"/>
  <stop offset=".62" stop-color="#7f8ba3"/><stop offset="1" stop-color="#d5dcea"/></linearGradient>
 <linearGradient id="metalL" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0" stop-color="#ffffff"/><stop offset="1" stop-color="#aab6cc"/></linearGradient>
 <linearGradient id="navy" x1="0" y1="0" x2="1" y2="1">
  <stop offset="0" stop-color="#4c68a8"/><stop offset=".55" stop-color="#25386b"/><stop offset="1" stop-color="#16244a"/></linearGradient>
 <linearGradient id="navy2" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0" stop-color="#5a78bd"/><stop offset="1" stop-color="#2a3f78"/></linearGradient>
 <linearGradient id="dark" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0" stop-color="#1b2850"/><stop offset="1" stop-color="#0c1430"/></linearGradient>
 <linearGradient id="cream" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0" stop-color="#fbf6e6"/><stop offset="1" stop-color="#ddd3b8"/></linearGradient>
 <radialGradient id="pedTop" cx=".5" cy=".4" r=".7">
  <stop offset="0" stop-color="#3a4d86"/><stop offset="1" stop-color="#101a3a"/></radialGradient>
 <radialGradient id="glow" cx=".5" cy=".5" r=".5">
  <stop offset="0" stop-color="#4f8bff" stop-opacity=".55"/><stop offset="1" stop-color="#4f8bff" stop-opacity="0"/></radialGradient>
 <linearGradient id="orb" x1="0" y1="0" x2="1" y2="0">
  <stop offset="0" stop-color="#6fa0ff" stop-opacity="0"/><stop offset=".5" stop-color="#6fa0ff" stop-opacity=".85"/>
  <stop offset="1" stop-color="#6fa0ff" stop-opacity="0"/></linearGradient>
 <filter id="blur" x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="4"/></filter>
 <filter id="sh" x="-30%" y="-30%" width="160%" height="170%"><feDropShadow dx="0" dy="5" stdDeviation="4" flood-color="#000" flood-opacity=".45"/></filter>
</defs>
<ellipse cx="100" cy="168" rx="92" ry="22" fill="url(#glow)"/>
<ellipse cx="100" cy="124" rx="94" ry="26" fill="none" stroke="url(#orb)" stroke-width="2" transform="rotate(-12 100 124)"/>
<ellipse cx="100" cy="178" rx="64" ry="14" fill="#0a1128"/>
<path d="M36 170v8a64 14 0 0 0 128 0v-8z" fill="#0f1a3a"/>
<ellipse cx="100" cy="170" rx="64" ry="14" fill="url(#pedTop)" stroke="#6f9bff" stroke-opacity=".4"/>
<ellipse cx="100" cy="170" rx="46" ry="9" fill="none" stroke="#6f9bff" stroke-opacity=".22"/>
"""

def gear(cx, cy, r, teeth, th, tw, fill):
    s = f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{fill}"/>'
    for i in range(teeth):
        a = 360 / teeth * i
        s += f'<rect x="{cx - tw/2}" y="{cy - r - th + 2}" width="{tw}" height="{th}" rx="2" fill="{fill}" transform="rotate({a} {cx} {cy})"/>'
    return s

ICONS = {}

ICONS["vault"] = """
<g filter="url(#sh)">
 <path d="M72 92V66a28 28 0 0 1 56 0v26" fill="none" stroke="url(#metal)" stroke-width="13" stroke-linecap="round"/>
 <path d="M72 92V66a28 28 0 0 1 56 0" fill="none" stroke="#fff" stroke-opacity=".45" stroke-width="3" stroke-linecap="round" transform="translate(-3 -3)"/>
 <rect x="50" y="88" width="100" height="74" rx="14" fill="url(#metal)"/>
 <rect x="50" y="88" width="100" height="74" rx="14" fill="none" stroke="#fff" stroke-opacity=".6"/>
 <rect x="128" y="88" width="22" height="74" rx="11" fill="#2b3550" opacity=".22"/>
 <rect x="58" y="94" width="84" height="8" rx="4" fill="#fff" opacity=".35"/>
 <circle cx="100" cy="120" r="11" fill="#141c38"/>
 <path d="M95 126h10l3 20H92z" fill="#141c38"/>
</g>"""

ICONS["add"] = """
<g filter="url(#sh)">
 <path d="M44 72h38l10 12h56a6 6 0 0 1 6 6v62a8 8 0 0 1-8 8H52a8 8 0 0 1-8-8z" fill="url(#navy)"/>
 <rect x="58" y="78" width="84" height="56" rx="3" fill="url(#cream)" transform="rotate(-3 100 106)"/>
 <rect x="62" y="70" width="80" height="56" rx="3" fill="#efe9d6" transform="rotate(2 100 100)"/>
 <path d="M44 104a8 8 0 0 1 8-8h96a8 8 0 0 1 8 8v52a8 8 0 0 1-8 8H52a8 8 0 0 1-8-8z" fill="url(#navy2)" stroke="#9db8f2" stroke-opacity=".45"/>
 <rect x="52" y="100" width="96" height="6" rx="3" fill="#fff" opacity=".18"/>
 <rect x="93" y="112" width="14" height="40" rx="4" fill="url(#metalL)"/>
 <rect x="80" y="125" width="40" height="14" rx="4" fill="url(#metalL)"/>
</g>"""

ICONS["zk"] = """
<g filter="url(#sh)">
 <path d="M100 26l54 19v47c0 33-23 56-54 68-31-12-54-35-54-68V45z" fill="url(#metal)"/>
 <path d="M100 38l43 15v40c0 26-18 45-43 56-25-11-43-30-43-56V53z" fill="url(#navy)"/>
 <path d="M100 38l-43 15v40c0 26 18 45 43 56z" fill="#fff" opacity=".1"/>
 <path d="M78 96l16 16 30-34" fill="none" stroke="url(#metalL)" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/>
</g>"""

ICONS["health"] = """
<g filter="url(#sh)">
 <g filter="url(#blur)" opacity=".9"><path d="M68 44L50 64l18 20M132 44l18 20-18 20M112 36L88 92" fill="none" stroke="#3b82ff" stroke-width="11" stroke-linecap="round" stroke-linejoin="round"/></g>
 <path d="M68 44L50 64l18 20M132 44l18 20-18 20M112 36L88 92" fill="none" stroke="#6aa2ff" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/>
 <path d="M68 44L50 64l18 20M132 44l18 20-18 20M112 36L88 92" fill="none" stroke="#dbe8ff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
 <rect x="42" y="132" width="116" height="28" rx="5" fill="url(#navy)"/>
 <rect x="48" y="146" width="104" height="9" rx="2" fill="url(#cream)"/>
 <rect x="42" y="132" width="116" height="7" rx="3" fill="#fff" opacity=".18"/>
 <rect x="50" y="104" width="100" height="28" rx="5" fill="url(#navy2)" transform="rotate(-2 100 118)"/>
 <rect x="56" y="118" width="88" height="9" rx="2" fill="url(#cream)" transform="rotate(-2 100 122)"/>
</g>"""

ticks = "".join(
    f'<rect x="99" y="62" width="2" height="{8 if i % 3 == 0 else 5}" fill="#c6d2ee" transform="rotate({i*30} 100 104)"/>'
    for i in range(12))
ICONS["totp"] = f"""
<g filter="url(#sh)">
 <g stroke="#6aa2ff" stroke-width="4" stroke-linecap="round"><path d="M18 96h26" opacity=".9"/><path d="M10 110h34" opacity=".7"/><path d="M22 124h22" opacity=".5"/></g>
 <rect x="90" y="30" width="20" height="12" rx="3" fill="url(#metal)"/>
 <rect x="94" y="40" width="12" height="14" fill="url(#metal)"/>
 <rect x="138" y="52" width="14" height="10" rx="3" fill="url(#metal)" transform="rotate(42 145 57)"/>
 <circle cx="100" cy="104" r="52" fill="url(#metal)"/>
 <circle cx="100" cy="104" r="43" fill="url(#dark)"/>
 {ticks}
 <path d="M100 104V74" stroke="#e6edfb" stroke-width="4" stroke-linecap="round"/>
 <path d="M100 104l22-12" stroke="#6aa2ff" stroke-width="4" stroke-linecap="round"/>
 <circle cx="100" cy="104" r="5" fill="#e6edfb"/>
 <path d="M62 78a50 50 0 0 1 30-26" stroke="#fff" stroke-opacity=".5" stroke-width="4" fill="none" stroke-linecap="round" transform="translate(-6 0)"/>
</g>"""

ICONS["backup"] = f"""
<g filter="url(#sh)">
 <path d="M76 82V66a8 8 0 0 1 8-8h32a8 8 0 0 1 8 8v16" fill="none" stroke="url(#metal)" stroke-width="9" stroke-linecap="round"/>
 <rect x="44" y="80" width="112" height="78" rx="11" fill="url(#metal)"/>
 <rect x="44" y="80" width="112" height="30" rx="11" fill="#fff" opacity=".28"/>
 <rect x="44" y="108" width="112" height="4" fill="#4a5672" opacity=".5"/>
 <rect x="54" y="104" width="10" height="14" rx="2" fill="#4a5672"/><rect x="136" y="104" width="10" height="14" rx="2" fill="#4a5672"/>
 <g>{gear(100, 136, 11, 8, 6, 6, "#2f3b5c")}<circle cx="100" cy="136" r="5" fill="#d5dcea"/></g>
</g>"""

ICONS["key"] = """
<g filter="url(#sh)" transform="rotate(-32 100 100)">
 <circle cx="62" cy="100" r="30" fill="none" stroke="url(#metal)" stroke-width="17"/>
 <circle cx="62" cy="100" r="30" fill="none" stroke="#fff" stroke-opacity=".45" stroke-width="3" transform="translate(-2 -2)"/>
 <rect x="88" y="92" width="82" height="16" rx="8" fill="url(#metal)"/>
 <rect x="94" y="94" width="70" height="4" rx="2" fill="#fff" opacity=".55"/>
 <rect x="138" y="106" width="12" height="20" rx="3" fill="url(#metal)"/>
 <rect x="156" y="106" width="12" height="14" rx="3" fill="url(#metal)"/>
 <circle cx="62" cy="100" r="8" fill="#6aa2ff" opacity=".9"/>
</g>"""

lines = "".join(
    f'<circle cx="80" cy="{y}" r="4" fill="#4f8bff"/><rect x="92" y="{y-3}" width="{w}" height="6" rx="3" fill="#8b97b4"/>'
    for y, w in ((82, 36), (104, 28), (126, 36)))
ICONS["log"] = f"""
<g filter="url(#sh)">
 <rect x="54" y="38" width="92" height="124" rx="12" fill="url(#navy)"/>
 <rect x="54" y="38" width="92" height="124" rx="12" fill="none" stroke="#9db8f2" stroke-opacity=".4"/>
 <rect x="63" y="54" width="74" height="98" rx="6" fill="url(#cream)"/>
 {lines}
 <rect x="80" y="30" width="40" height="20" rx="7" fill="url(#metal)"/>
 <rect x="91" y="35" width="18" height="6" rx="3" fill="#2f3b5c"/>
</g>"""

ICONS["tips"] = """
<g filter="url(#sh)">
 <circle cx="100" cy="78" r="56" fill="#ffd85a" opacity=".35" filter="url(#blur)"/>
 <path d="M100 32a44 44 0 0 0-26 79c5 4 8 9 8 15v6h36v-6c0-6 3-11 8-15a44 44 0 0 0-26-79z" fill="url(#bulb)"/>
 <path d="M84 52a30 30 0 0 1 24-12" fill="none" stroke="#fff" stroke-opacity=".8" stroke-width="5" stroke-linecap="round"/>
 <path d="M90 100l10 16 10-16" fill="none" stroke="#c98a14" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" opacity=".7"/>
 <rect x="80" y="128" width="40" height="9" rx="4" fill="url(#metal)"/>
 <rect x="82" y="139" width="36" height="9" rx="4" fill="url(#metal)"/>
 <path d="M90 150h20a6 6 0 0 1-6 8h-8a6 6 0 0 1-6-8z" fill="url(#metal)"/>
</g>"""

ICONS["gear"] = f"""
<g filter="url(#sh)">
 {gear(100, 98, 40, 10, 16, 20, "url(#metal)")}
 <circle cx="100" cy="98" r="40" fill="none" stroke="#fff" stroke-opacity=".5"/>
 <circle cx="100" cy="98" r="22" fill="url(#dark)"/>
 <circle cx="100" cy="98" r="22" fill="none" stroke="#6f9bff" stroke-opacity=".6" stroke-width="2"/>
 <circle cx="100" cy="98" r="9" fill="url(#metalL)"/>
</g>"""

ICONS["refresh"] = """
<g filter="url(#sh)">
 <path d="M52 100a48 48 0 0 1 82-34" fill="none" stroke="url(#metal)" stroke-width="15" stroke-linecap="round"/>
 <path d="M148 100a48 48 0 0 1-82 34" fill="none" stroke="url(#navy2)" stroke-width="15" stroke-linecap="round"/>
 <path d="M128 38l26 30-38 6z" fill="url(#metal)"/>
 <path d="M72 162l-26-30 38-6z" fill="url(#navy2)"/>
 <circle cx="100" cy="100" r="9" fill="#6aa2ff" opacity=".9"/>
</g>"""

ICONS["trash"] = """
<g filter="url(#sh)">
 <rect x="84" y="34" width="32" height="12" rx="5" fill="url(#metal)"/>
 <rect x="50" y="44" width="100" height="16" rx="8" fill="url(#metal)"/>
 <path d="M58 64h84l-7 92a8 8 0 0 1-8 7H73a8 8 0 0 1-8-7z" fill="url(#metal)"/>
 <path d="M58 64h84l-1.5 20H59.5z" fill="#fff" opacity=".3"/>
 <g stroke="#c0392b" stroke-width="7" stroke-linecap="round" opacity=".9"><path d="M84 92v52"/><path d="M100 92v52"/><path d="M116 92v52"/></g>
</g>"""

BULB = ('<linearGradient id="bulb" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff6c4"/>'
        '<stop offset=".6" stop-color="#ffd24d"/><stop offset="1" stop-color="#f2a512"/></linearGradient>')

os.makedirs(OUT, exist_ok=True)
for name, body in ICONS.items():
    defs = DEFS.replace("</defs>", BULB + "</defs>", 1) if name == "tips" else DEFS
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200" width="200" height="200">'
           + defs + body + "</svg>")
    with open(os.path.join(OUT, name + ".svg"), "w", encoding="utf-8") as f:
        f.write(svg)
print("OK", len(ICONS))
