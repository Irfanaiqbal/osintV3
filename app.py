#!/usr/bin/env python3
import subprocess, threading, queue, time, re, socket, ssl, datetime, os, hashlib, hmac
from flask import Flask, request, Response, render_template, jsonify, redirect, url_for, session, send_from_directory
import requests
import whois
from collections import deque
import uuid
import json
import sqlite3
import secrets
from werkzeug.security import check_password_hash, generate_password_hash
from flask import abort
import geoip
from phone_breaches import lookup_phone_breaches
import ipaddress

app = Flask(__name__)
app.secret_key = os.environ.get('ADMIN_SECRET_KEY') or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict',
                  SESSION_COOKIE_SECURE=os.environ.get('SESSION_COOKIE_SECURE', '0') == '1',
                  PERMANENT_SESSION_LIFETIME=datetime.timedelta(minutes=30))

# ============================================================
#  DATABASE — request logging (completely hidden from public)
# ============================================================
DB_PATH = os.environ.get('LOG_DB', 'shadowtrace_logs.db')

def db_init():
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.execute('''CREATE TABLE IF NOT EXISTS scans (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        ts        TEXT    NOT NULL,
        ip        TEXT    NOT NULL,
        mode      TEXT    NOT NULL,
        target    TEXT    NOT NULL,
        ua        TEXT,
        country   TEXT,
        result_ct INTEGER DEFAULT 0
    )''')
    cur.execute('''CREATE TABLE IF NOT EXISTS rate_blocks (
        id  INTEGER PRIMARY KEY AUTOINCREMENT,
        ts  TEXT NOT NULL,
        ip  TEXT NOT NULL,
        msg TEXT
    )''')
    cur.execute('''CREATE TABLE IF NOT EXISTS notices (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        heading    TEXT    NOT NULL,
        content    TEXT    NOT NULL,
        link_url   TEXT,
        color_key  TEXT    DEFAULT 'cyan',
        active     INTEGER DEFAULT 1,
        created_at TEXT    NOT NULL
    )''')
    cur.execute('CREATE TABLE IF NOT EXISTS admin_attempts (bucket TEXT NOT NULL, ts REAL NOT NULL)')
    cur.execute('CREATE INDEX IF NOT EXISTS admin_attempt_idx ON admin_attempts(bucket,ts)')
    cur.execute('CREATE TABLE IF NOT EXISTS admin_sessions (sid TEXT PRIMARY KEY, expires REAL NOT NULL)')
    con.commit()
    con.close()

# ============================================================
#  NOTICE BOARD — admin-controlled banners on public page
# ============================================================
NOTICE_COLORS = {
    'cyan':   {'label': 'Cyan',   'hex': '#00e5ff', 'bg': 'rgba(0,229,255,.10)',  'glow': 'rgba(0,229,255,.25)'},
    'purple': {'label': 'Purple', 'hex': '#9b5de5', 'bg': 'rgba(155,93,229,.10)', 'glow': 'rgba(155,93,229,.25)'},
    'green':  {'label': 'Green',  'hex': '#00f5a0', 'bg': 'rgba(0,245,160,.10)',  'glow': 'rgba(0,245,160,.22)'},
    'pink':   {'label': 'Pink',   'hex': '#ff4d8f', 'bg': 'rgba(255,77,143,.10)', 'glow': 'rgba(255,77,143,.24)'},
    'yellow': {'label': 'Yellow', 'hex': '#ffd166', 'bg': 'rgba(255,209,102,.10)','glow': 'rgba(255,209,102,.22)'},
    'orange': {'label': 'Orange', 'hex': '#ff9a3c', 'bg': 'rgba(255,154,60,.10)', 'glow': 'rgba(255,154,60,.22)'},
    'blue':   {'label': 'Blue',   'hex': '#4488ff', 'bg': 'rgba(68,136,255,.10)', 'glow': 'rgba(68,136,255,.24)'},
    'red':    {'label': 'Red',    'hex': '#ff4455', 'bg': 'rgba(255,68,85,.10)',  'glow': 'rgba(255,68,85,.24)'},
}

def _notice_color(key):
    return NOTICE_COLORS.get(key, NOTICE_COLORS['cyan'])

def get_active_notices():
    con = sqlite3.connect(DB_PATH)
    rows = con.execute(
        'SELECT id,heading,content,link_url,color_key FROM notices WHERE active=1 ORDER BY id DESC'
    ).fetchall()
    con.close()
    out = []
    for r in rows:
        c = _notice_color(r[4])
        out.append({'id': r[0], 'heading': r[1], 'content': r[2], 'link_url': r[3],
                    'hex': c['hex'], 'bg': c['bg'], 'glow': c['glow']})
    return out

def get_all_notices():
    con = sqlite3.connect(DB_PATH)
    rows = con.execute(
        'SELECT id,heading,content,link_url,color_key,active,created_at FROM notices ORDER BY id DESC'
    ).fetchall()
    con.close()
    out = []
    for r in rows:
        c = _notice_color(r[4])
        out.append({'id': r[0], 'heading': r[1], 'content': r[2], 'link_url': r[3] or '',
                    'color_key': r[4], 'hex': c['hex'], 'active': r[5], 'created_at': r[6]})
    return out

def _bg(fn, *a):
    """Logging + geo lookup off the request/scan thread."""
    threading.Thread(target=fn, args=a, daemon=True).start()

def _db_log_scan(ts, ip, mode, target, ua, result_ct):
    try:
        code, name = geoip.lookup(ip, DB_PATH)
        with sqlite3.connect(DB_PATH) as con:
            con.execute(
                'INSERT INTO scans (ts,ip,mode,target,ua,result_ct,country,country_code) VALUES (?,?,?,?,?,?,?,?)',
                (ts, ip, mode, target, ua, result_ct, name, code))
    except Exception:
        app.logger.exception('scan log failed')

def _db_log_block(ts, ip, msg):
    try:
        code, name = geoip.lookup(ip, DB_PATH)
        with sqlite3.connect(DB_PATH) as con:
            con.execute('INSERT INTO rate_blocks (ts,ip,msg,country,country_code) VALUES (?,?,?,?,?)',
                        (ts, ip, msg, name, code))
    except Exception:
        app.logger.exception('block log failed')

def db_log_scan(ip, mode, target, ua, result_ct=0):
    _bg(_db_log_scan, datetime.datetime.utcnow().isoformat(), ip, mode, target, ua, result_ct)

def db_log_block(ip, msg):
    _bg(_db_log_block, datetime.datetime.utcnow().isoformat(), ip, msg)

db_init()
geoip.init(DB_PATH)

# ============================================================
#  ADMIN CREDENTIALS — change these or use env vars
# ============================================================
ADMIN_USERNAME = os.environ.get('ADMIN_USER', 'haleema5')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASS', 'haleema@3120')
ADMIN_PASSWORD_HASH = os.environ.get('ADMIN_PASSWORD_HASH') or generate_password_hash(ADMIN_PASSWORD)
ADMIN_ENABLED = os.environ.get('ADMIN_ENABLED', '1') != '0'
ADMIN_LOCAL = os.environ.get('ADMIN_LOCAL_DEV') == '1'
# Hidden admin panel URL segment — not linked anywhere on the site
ADMIN_PREFIX    = os.environ.get('ADMIN_PREFIX', 'x7k9m-panel')

# ============================================================
#  RATE LIMITING
# ============================================================
MAX_CONCURRENT_REQUESTS = 8   # matches gunicorn thread count — keep in sync w/ gunicorn.conf.py
MAX_REQUESTS_PER_IP     = 10
IP_REQUEST_WINDOW       = 60
active_requests = 0
request_queue   = deque()
request_lock    = threading.Lock()
ip_request_log  = {}
ip_lock         = threading.Lock()

# Render sets RENDER=true on every service. Before, TRUSTED_PROXY_HOPS only came
# from render.yaml; a service made in the dashboard never got it, so the app
# logged the proxy's address (127.0.0.1) instead of the visitor's.
ON_RENDER = os.environ.get('RENDER', '').lower() == 'true'
TRUSTED_PROXY_HOPS = max(0, int(os.environ.get('TRUSTED_PROXY_HOPS') or (1 if ON_RENDER else 0)))
BEHIND_PROXY = TRUSTED_PROXY_HOPS > 0
# Render sits behind Cloudflare, which overwrites these headers with the real
# client address, so a visitor cannot spoof them.
EDGE_IP_HEADERS = ('CF-Connecting-IP', 'True-Client-IP')

def _valid_ip(v):
    try:
        return str(ipaddress.ip_address((v or '').strip()))
    except ValueError:
        return None

def _is_internal(ip):
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_loopback or a.is_link_local

def get_real_ip():
    """Real client IP. Direct connection -> socket address. Behind a proxy ->
    edge header, else X-Forwarded-For read from the right (left side is
    client-controlled), skipping internal proxy hops."""
    remote = _valid_ip(request.remote_addr) or '0.0.0.0'
    if not BEHIND_PROXY:
        return remote
    for h in EDGE_IP_HEADERS:
        ip = _valid_ip(request.headers.get(h))
        if ip:
            return ip
    parts = [_valid_ip(p) for p in request.headers.get('X-Forwarded-For', '').split(',')]
    parts = [p for p in parts if p]
    if not parts:
        return remote
    idx = len(parts) - min(TRUSTED_PROXY_HOPS, len(parts))
    while idx > 0 and _is_internal(parts[idx]):
        idx -= 1  # step past internal load balancers
    return parts[idx]

def check_ip_rate_limit(ip):
    now = time.time()
    with ip_lock:
        timestamps = ip_request_log.get(ip, [])
        timestamps = [t for t in timestamps if now - t < IP_REQUEST_WINDOW]
        if len(timestamps) >= MAX_REQUESTS_PER_IP:
            return False
        timestamps.append(now)
        ip_request_log[ip] = timestamps
        if len(ip_request_log) > 5000:
            for k in [k for k, v in ip_request_log.items() if not v or now - v[-1] > IP_REQUEST_WINDOW]:
                ip_request_log.pop(k, None)
    return True

# ============================================================
#  INPUT VALIDATION
# ============================================================
import tempfile, shutil, sys, importlib.util
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

EMAIL_RE  = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}$')
DOMAIN_RE = re.compile(r'^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)*\.[a-z]{2,}$')
USER_RE   = re.compile(r'^[A-Za-z0-9._\-]{1,50}$')

def validate_target(mode, target):
    """Return (ok, normalised_target_or_error_message)."""
    target = (target or '').strip()
    if not target or len(target) > 256:
        return False, 'Enter a target to scan'

    if mode == 'email':
        target = target.lower()
        if not EMAIL_RE.match(target):
            return False, "That doesn't look like a valid email address"

    elif mode == 'domain':
        t = re.sub(r'^[a-z][a-z0-9+.\-]*://', '', target.lower())
        t = re.split(r'[/?#]', t, 1)[0].split('@')[-1].split(':')[0].rstrip('.')
        if not DOMAIN_RE.match(t):
            return False, "That doesn't look like a valid domain (e.g. example.com)"
        target = t

    elif mode == 'phone':
        if not target.startswith('+'):
            return False, 'Country code is required. Start with + (e.g. +91 98765 43210)'
        if not re.match(r'^\+[0-9\s\-().]+$', target):
            return False, 'After the + use digits only (spaces, dashes and brackets are fine)'
        digits = re.sub(r'\D', '', target)
        if not 8 <= len(digits) <= 15:
            return False, 'Phone number must be 8 to 15 digits including the country code'
        target = '+' + digits

    elif mode == 'username':
        target = target.lstrip('@')
        if not USER_RE.match(target):
            return False, 'Username can only use letters, numbers, dots, dashes and underscores'

    else:
        return False, 'Unknown scan mode'

    return True, target

# ============================================================
#  USERNAME PLATFORMS
# ============================================================
USERNAME_PLATFORMS = {
    "GitHub":         "https://github.com/{u}",
    "GitLab":         "https://gitlab.com/{u}",
    "Bitbucket":      "https://bitbucket.org/{u}",
    "SourceForge":    "https://sourceforge.net/u/{u}",
    "Gitea":          "https://gitea.com/{u}",
    "CodePen":        "https://codepen.io/{u}",
    "Replit":         "https://replit.com/@{u}",
    "Kaggle":         "https://www.kaggle.com/{u}",
    "HackerRank":     "https://www.hackerrank.com/{u}",
    "LeetCode":       "https://leetcode.com/{u}",
    "Twitter / X":    "https://twitter.com/{u}",
    "Instagram":      "https://www.instagram.com/{u}/",
    "Facebook":       "https://www.facebook.com/{u}",
    "Reddit":         "https://www.reddit.com/user/{u}/",
    "TikTok":         "https://www.tiktok.com/@{u}",
    "Threads":        "https://www.threads.net/@{u}",
    "Pinterest":      "https://www.pinterest.com/{u}/",
    "Tumblr":         "https://{u}.tumblr.com",
    "Snapchat":       "https://www.snapchat.com/add/{u}",
    "Telegram":       "https://t.me/{u}",
    "Discord":        "https://discord.com/users/{u}",
    "Matrix":         "https://matrix.to/#/@{u}:matrix.org",
    "YouTube":        "https://www.youtube.com/@{u}",
    "Twitch":         "https://www.twitch.tv/{u}",
    "Vimeo":          "https://vimeo.com/{u}",
    "SoundCloud":     "https://soundcloud.com/{u}",
    "Mixcloud":       "https://www.mixcloud.com/{u}",
    "Bandcamp":       "https://bandcamp.com/{u}",
    "DeviantArt":     "https://www.deviantart.com/{u}",
    "Behance":        "https://www.behance.net/{u}",
    "Dribbble":       "https://dribbble.com/{u}",
    "Medium":         "https://medium.com/@{u}",
    "Substack":       "https://{u}.substack.com",
    "Stack Overflow": "https://stackoverflow.com/users/{u}",
    "Quora":          "https://www.quora.com/profile/{u}",
    "Steam":          "https://steamcommunity.com/id/{u}",
    "Epic Games":     "https://www.epicgames.com/id/{u}",
    "Roblox":         "https://www.roblox.com/user.aspx?username={u}",
    "Fiverr":         "https://www.fiverr.com/{u}",
    "Upwork":         "https://www.upwork.com/freelancers/{u}",
    "LinkedIn":       "https://www.linkedin.com/in/{u}",
    "Pastebin":       "https://pastebin.com/u/{u}",
    "Keybase":        "https://keybase.io/{u}",
    "About.me":       "https://about.me/{u}",
    "ProductHunt":    "https://www.producthunt.com/@{u}",
}


# Sites that answer 200 for any name (login walls / SPAs). We can't verify them
# server-side, so they are offered as "check manually" links instead of fake hits.
MANUAL_CHECK = {'Twitter / X', 'Instagram', 'Facebook', 'LinkedIn', 'Discord', 'Snapchat',
                'Telegram', 'Matrix', 'Epic Games', 'Upwork', 'Quora'}

MISSING_HINTS = (
    "this account doesn't exist", 'user not found', 'profile not found', "couldn't find this account",
    'could not be found', 'page not found', 'no user found', 'nobody on reddit goes by that name',
    'the page you requested could not be found', 'sorry, this page', 'there is nothing here',
)
MISSING_TITLE = ('not found', '404', "doesn't exist", 'does not exist', 'no such', 'page unavailable')
UA_HDR = {'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36',
          'Accept-Language': 'en-US,en;q=0.8'}

# ============================================================
#  RESULT MESSAGES  (what the browser receives over SSE)
# ============================================================
def _safe_url(u):
    try:
        return bool(u) and urlparse(str(u)).scheme in ('http', 'https')
    except Exception:
        return False

def card(title, body='', *, group='', tag='', icon='fa-circle-info', fields=None, url='',
         avatar='', links=None, tone='', kind='info', count=True, copy=None):
    fields = [{'k': str(k), 'v': str(v)} for k, v in (fields or []) if v not in (None, '')]
    links  = [{'label': l, 'url': u} for l, u in (links or []) if _safe_url(u)]
    if copy is None:
        copy = ' | '.join(x for x in [title, body] + [f"{f['k']}: {f['v']}" if f['k'] else f['v'] for f in fields] if x)
    return json.dumps({
        'type': 'card', 'kind': kind, 'title': str(title), 'body': str(body), 'group': group, 'tag': tag,
        'icon': icon, 'fields': fields, 'url': url if _safe_url(url) else '',
        'avatar': avatar if _safe_url(avatar) else '', 'links': links, 'tone': tone,
        'count': count, 'copy': copy,
    })

def msg_status(text, pct=None):
    return json.dumps({'type': 'status', 'text': text, 'pct': pct})

def msg_summary(found, **extra):
    return json.dumps({'type': 'summary', 'found': found, **extra})

def msg_breaches(items, error=''):
    return json.dumps({'type': 'breaches', 'items': items, 'error': error})

# ============================================================
#  EXTERNAL TOOL RUNNER  (user-scanner / phonsint → JSON file)
#  Reads the tool's structured JSON instead of scraping terminal
#  text, so banners, hints and "Scan complete" lines never leak in.
# ============================================================
EMAIL_SCAN_TIMEOUT = 110
PHONE_SCAN_TIMEOUT = 100
XON_API_URL = 'https://api.xposedornot.com/v1/check-email/{email}'

def _breach_items(data):
    """Normalise both detailed and compact XposedOrNot response formats."""
    exposed = data.get('ExposedBreaches') or data.get('exposedBreaches')
    if isinstance(exposed, dict):
        nested = _breach_items(exposed)
        if nested:
            return nested
    details = data.get('breaches_details') or data.get('breach_details') or []
    if isinstance(details, dict):
        details = [dict(value, breach=value.get('breach') or key)
                   for key, value in details.items() if isinstance(value, dict)]
    items = []
    for entry in details if isinstance(details, list) else []:
        if not isinstance(entry, dict):
            continue
        name = entry.get('breach') or entry.get('name') or entry.get('title')
        if not name:
            continue
        items.append({
            'name': str(name), 'domain': str(entry.get('domain') or ''),
            'date': str(entry.get('xposed_date') or entry.get('breached_date') or entry.get('date') or ''),
            'data': str(entry.get('xposed_data') or entry.get('exposed_data') or entry.get('data') or ''),
            'industry': str(entry.get('industry') or ''),
        })
    if items:
        return items
    compact = data.get('breaches') or []
    if len(compact) == 1 and isinstance(compact[0], list):
        compact = compact[0]
    return [{'name': str(name), 'domain': '', 'date': '', 'data': '', 'industry': ''}
            for name in compact if isinstance(name, (str, int, float))]

def check_email_breaches(target):
    try:
        response = requests.get(
            XON_API_URL.format(email=target), params={'include_details': 'true'},
            headers={'Accept': 'application/json', 'User-Agent': UA_HDR['User-Agent']}, timeout=15,
        )
        if response.status_code == 404:
            return [], ''
        response.raise_for_status()
        data = response.json()
        items = _breach_items(data if isinstance(data, dict) else {})
        if not items or all(item.get('domain') for item in items):
            return items, ''

        # check-email returns breach IDs; analytics supplies the display metadata.
        analytics = requests.get(
            'https://api.xposedornot.com/v1/breach-analytics', params={'email': target},
            headers={'Accept': 'application/json', 'User-Agent': UA_HDR['User-Agent']}, timeout=20,
        )
        analytics.raise_for_status()
        analytics_data = analytics.json()
        details = _breach_items(analytics_data if isinstance(analytics_data, dict) else {})
        by_name = {item['name'].casefold(): item for item in details}
        return [{**item, **by_name.get(item['name'].casefold(), {})} for item in items], ''
    except (requests.RequestException, ValueError):
        app.logger.warning('XposedOrNot lookup failed', exc_info=True)
        if 'items' in locals() and items:
            return items, ''
        return [], 'Breach data is temporarily unavailable. The platform results above are unaffected.'

def queue_email_breaches(target, q):
    q.put(msg_status('Checking breach exposure', 95))
    breaches, breach_error = check_email_breaches(target)
    q.put(msg_breaches(breaches, breach_error))

def tool_cmd(binary, module):
    exe = shutil.which(binary)
    if exe:
        return [exe]
    if importlib.util.find_spec(module):
        return [sys.executable, '-m', module]
    return None

def run_json_tool(cmd, q, label, timeout):
    """Run a CLI that supports `-f json -o FILE`. Returns (rows|None, timed_out)."""
    tmp = tempfile.mkdtemp(prefix='st_')
    out = os.path.join(tmp, 'out.json')
    p = None
    try:
        p = subprocess.Popen(cmd + ['-f', 'json', '-o', out],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t0, last = time.time(), -2
        while p.poll() is None:
            el = time.time() - t0
            if el > timeout:
                p.kill(); p.wait()
                return None, True
            if el - last >= 2:
                q.put(msg_status(f'{label} · {int(el)}s'))
                last = el
            time.sleep(0.4)
        if os.path.exists(out):
            with open(out, 'r', encoding='utf-8') as f:
                data = json.load(f)
            return (data if isinstance(data, list) else None), False
        return None, False
    except (OSError, ValueError):
        return None, False
    finally:
        if p and p.poll() is None:
            p.kill()
        shutil.rmtree(tmp, ignore_errors=True)

def _label(r):
    return str(r.get('status', '')).strip().lower()

def found_results(rows):
    seen, out = set(), []
    for r in rows or []:
        if _label(r) in ('registered', 'found', 'taken'):
            key = (r.get('site_name') or '').lower()
            if key and key not in seen:
                seen.add(key)
                out.append(r)
    return out

def result_fields(r):
    fields = []
    for k, v in (r.get('extra') or {}).items():
        if v in (None, '', False):
            continue
        s = str(v)
        fields.append((k, s if len(s) <= 140 else s[:137] + '…'))
    for k, v in (r.get('media') or {}).items():
        if v in (None, '') or any(x in str(k).lower() for x in ('avatar', 'photo', 'image', 'picture', 'pic')):
            continue
        s = str(v)
        fields.append((k, s if len(s) <= 140 else s[:137] + '…'))
    return fields

def result_avatar(r):
    for k, v in (r.get('media') or {}).items():
        if any(x in str(k).lower() for x in ('avatar', 'photo', 'image', 'picture', 'pic')) and _safe_url(v):
            return v
    return ''

def account_card(r, tag, icon='fa-circle-check'):
    fields = result_fields(r)
    profile = next((v for k, v in fields if k in ('profile', 'profile_url', 'url') and _safe_url(v)), '')
    return card(r.get('site_name') or 'Unknown', group=(r.get('category') or '').title(), tag=tag,
                icon=icon, fields=[(k, v) for k, v in fields if v != profile], url=profile or r.get('url') or '',
                avatar=result_avatar(r), kind='account', tone='ok')

# ============================================================
#  SCANNERS
# ============================================================
def scan_email(target, q):
    cmd = tool_cmd('user-scanner', 'user_scanner')
    if not cmd:
        q.put(card('user-scanner is not installed', 'Install it on the server with: pip install user-scanner',
                   icon='fa-triangle-exclamation', tone='bad', count=False))
        queue_email_breaches(target, q)
        return {'found': 0}
    rows, timed_out = run_json_tool(cmd + [f'--email={target}', '-t', '10'], q, 'Checking platforms', EMAIL_SCAN_TIMEOUT)
    if timed_out:
        q.put(card('Scan timed out', 'The scan took too long and was stopped. Try again in a moment.',
                   icon='fa-clock', tone='warn', count=False))
        queue_email_breaches(target, q)
        return {'found': 0}
    if rows is None:
        q.put(card('Scanner returned nothing', 'The email scanner failed to produce a report. Try again shortly.',
                   icon='fa-triangle-exclamation', tone='bad', count=False))
        queue_email_breaches(target, q)
        return {'found': 0}
    found = found_results(rows)
    for r in found:
        q.put(account_card(r, 'email'))
    queue_email_breaches(target, q)
    checked = sum(1 for r in rows if _label(r) in ('registered', 'not registered', 'found', 'not found', 'taken', 'available'))
    failed  = sum(1 for r in rows if _label(r) == 'error')
    return {'found': len(found), 'checked': checked, 'failed': failed}

def _looks_missing(resp, original_path):
    final = urlparse(resp.url).path.strip('/')
    if original_path and not final:
        return True                       # bounced to homepage
    text = resp.text[:20000]
    m = re.search(r'<title[^>]*>(.*?)</title>', text, re.I | re.S)
    if m and any(h in m.group(1).lower() for h in MISSING_TITLE):
        return True
    head = text[:8000].lower()
    return any(h in head for h in MISSING_HINTS)

def _check_username(name, tpl, u):
    url = tpl.format(u=u)
    try:
        r = requests.get(url, timeout=6, allow_redirects=True, headers=UA_HDR)
        if r.status_code != 200 or len(r.content) < 500:
            return None
        if _looks_missing(r, urlparse(url).path.strip('/')):
            return None
        return name, url
    except requests.RequestException:
        return None

def scan_username(target, q):
    checkable = {n: t for n, t in USERNAME_PLATFORMS.items() if n not in MANUAL_CHECK}
    total, done, found = len(checkable), 0, 0
    with ThreadPoolExecutor(max_workers=12) as pool:
        futs = [pool.submit(_check_username, n, t, target) for n, t in checkable.items()]
        for f in as_completed(futs):
            done += 1
            hit = f.result()
            if hit:
                name, url = hit
                found += 1
                q.put(card(name, group='Profiles', tag='username', icon='fa-user', url=url,
                           fields=[('profile', url)], kind='account', tone='ok', copy=url))
            if done % 3 == 0 or done == total:
                q.put(msg_status(f'Checked {done} of {total} platforms', round(done / total * 100)))
    links = [(n, t.format(u=target)) for n, t in USERNAME_PLATFORMS.items() if n in MANUAL_CHECK]
    q.put(card('Login-walled platforms', 'These sites answer every name the same way, so we can\u2019t verify them automatically. Open them to check by hand.',
               group='Check manually', tag='username', icon='fa-arrow-up-right-from-square',
               links=links, count=False, copy='\n'.join(u for _, u in links)))
    return {'found': found, 'checked': total}

def _first(v):
    return v[0] if isinstance(v, (list, tuple)) and v else v

def _fmt_date(v):
    v = _first(v)
    return v.strftime('%Y-%m-%d') if hasattr(v, 'strftime') else str(v)[:10]

def _is_public_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast or a.is_unspecified)
    except ValueError:
        return False

def _with_timeout(fn, secs, *a):
    ex = ThreadPoolExecutor(max_workers=1)
    try:
        return ex.submit(fn, *a).result(timeout=secs)
    except Exception:
        return None
    finally:
        ex.shutdown(wait=False)

def scan_domain(target, q):
    n = 0

    # ── WHOIS ──
    q.put(msg_status('Looking up WHOIS'))
    try:
        info = whois.whois(target)
        f = []
        if info.registrar: f.append(('Registrar', info.registrar))
        if info.creation_date:   f.append(('Created', _fmt_date(info.creation_date)))
        if info.expiration_date: f.append(('Expires', _fmt_date(info.expiration_date)))
        if info.updated_date:    f.append(('Updated', _fmt_date(info.updated_date)))
        if info.name_servers:
            ns = info.name_servers if isinstance(info.name_servers, (list, set, tuple)) else [info.name_servers]
            f.append(('Name servers', ', '.join(sorted({str(x).lower() for x in ns})[:4])))
        if info.status:
            f.append(('Status', str(_first(list(info.status) if isinstance(info.status, set) else info.status)).split()[0]))
        if info.emails:
            em = info.emails if isinstance(info.emails, list) else [info.emails]
            f.append(('Contact email', ', '.join(em[:3])))
        if info.country: f.append(('Country', info.country))
        if f:
            q.put(card('WHOIS', group='Registration', tag='domain', icon='fa-building', fields=f)); n += 1
        else:
            q.put(card('WHOIS', 'No public registration data returned (privacy-protected or unsupported TLD).',
                       group='Registration', tag='domain', icon='fa-building', tone='warn', count=False))
    except Exception:
        q.put(card('WHOIS', 'Lookup failed or the domain is not registered.', group='Registration',
                   tag='domain', icon='fa-building', tone='warn', count=False))

    # ── DNS ──
    q.put(msg_status('Resolving DNS records'))
    try:
        import dns.resolver
        for rtype in ('A', 'AAAA', 'MX', 'NS', 'TXT', 'CAA'):
            try:
                ans = dns.resolver.resolve(target, rtype, lifetime=5)
                vals = [str(r).strip('"') for r in ans][:10]
                if vals:
                    q.put(card(f'{rtype} records', group='DNS', tag='domain', icon='fa-network-wired',
                               fields=[('', v if len(v) < 200 else v[:197] + '…') for v in vals])); n += 1
            except Exception:
                pass
    except ImportError:
        q.put(card('DNS', 'dnspython is not installed on the server (pip install dnspython).',
                   group='DNS', tag='domain', icon='fa-network-wired', tone='warn', count=False))

    # ── IP ──
    ip_addr = None
    try:
        ip_addr = socket.gethostbyname(target)
        f = [('IP address', ip_addr)]
        rev = _with_timeout(lambda a: socket.gethostbyaddr(a)[0], 4, ip_addr)
        if rev: f.append(('Reverse DNS', rev))
        q.put(card('Resolved host', group='Network', tag='domain', icon='fa-location-dot', fields=f)); n += 1
    except Exception:
        pass

    # Never probe internal addresses from the server.
    if not ip_addr or not _is_public_ip(ip_addr):
        if ip_addr:
            q.put(card('Web & TLS probes skipped', 'The domain resolves to a private or reserved address.',
                       group='Network', tag='domain', icon='fa-shield-halved', tone='warn', count=False))
        return {'found': n}

    # ── HTTP (no redirect following) ──
    q.put(msg_status('Probing web server'))
    for scheme in ('https://', 'http://'):
        try:
            r = requests.get(scheme + target, timeout=6, headers=UA_HDR, allow_redirects=False)
            f = [('Request', f'{scheme}{target}'), ('Status', f'HTTP {r.status_code}')]
            if r.headers.get('Location'): f.append(('Redirects to', r.headers['Location'][:160]))
            if r.headers.get('Server'):   f.append(('Server', r.headers['Server'][:100]))
            if r.headers.get('X-Powered-By'): f.append(('Powered by', r.headers['X-Powered-By'][:100]))
            if 'cf-ray' in {k.lower() for k in r.headers} or 'cloudflare' in r.headers.get('Server', '').lower():
                f.append(('CDN', 'Cloudflare'))
            q.put(card('Web server', group='Web', tag='domain', icon='fa-globe', fields=f)); n += 1
            break
        except requests.RequestException:
            continue

    # ── TLS ──
    q.put(msg_status('Reading TLS certificate'))
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((target, 443), timeout=6) as raw:
            with ctx.wrap_socket(raw, server_hostname=target) as s:
                cert = s.getpeercert()
        get = lambda grp, key: next((i[0][1] for i in cert.get(grp, []) if i and i[0][0] == key), None)
        cn, issuer = get('subject', 'commonName'), get('issuer', 'organizationName')
        f, tone = [], ''
        if cn: f.append(('Common name', cn))
        if issuer: f.append(('Issuer', issuer))
        na = cert.get('notAfter')
        if na:
            ts = ssl.cert_time_to_seconds(na)
            days = int((ts - time.time()) // 86400)
            f.append(('Expires', f"{datetime.datetime.utcfromtimestamp(ts).strftime('%Y-%m-%d')} ({days} days left)"))
            tone = 'ok' if days > 30 else ('warn' if days > 7 else 'bad')
        sans = [v for t, v in cert.get('subjectAltName', []) if t == 'DNS']
        if sans: f.append(('Covers', ', '.join(sans[:4]) + (' …' if len(sans) > 4 else '')))
        q.put(card('TLS certificate', group='Web', tag='domain', icon='fa-lock', fields=f, tone=tone)); n += 1
    except Exception as e:
        q.put(card('TLS certificate', f'No valid TLS on port 443 ({type(e).__name__}).', group='Web',
                   tag='domain', icon='fa-lock-open', tone='warn', count=False))
    return {'found': n}

PHONE_TYPES = {0: 'Landline', 1: 'Mobile', 2: 'Landline or mobile', 3: 'Toll free', 4: 'Premium rate',
               5: 'Shared cost', 6: 'VoIP', 7: 'Personal number', 8: 'Pager', 9: 'UAN', 10: 'Voicemail'}

def scan_phone(target, q):
    digits = re.sub(r'\D', '', target)

    # ── number details ──
    try:
        import phonenumbers
        from phonenumbers import geocoder, carrier, timezone as tz_mod
        pn = phonenumbers.parse(target, None)
        valid = phonenumbers.is_valid_number(pn)
        f = [('Valid', 'Yes' if valid else 'No'),
             ('International', phonenumbers.format_number(pn, phonenumbers.PhoneNumberFormat.INTERNATIONAL)),
             ('E.164', phonenumbers.format_number(pn, phonenumbers.PhoneNumberFormat.E164))]
        region = geocoder.description_for_number(pn, 'en')
        if region: f.append(('Region', region))
        carr = carrier.name_for_number(pn, 'en')
        if carr: f.append(('Carrier', carr))
        f.append(('Line type', PHONE_TYPES.get(phonenumbers.number_type(pn), 'Unknown')))
        zones = [z for z in tz_mod.time_zones_for_number(pn) if z != 'Etc/Unknown']
        if zones: f.append(('Timezone', ', '.join(zones[:3])))
        q.put(card('Number details', group='Number', tag='phone', icon='fa-phone',
                   fields=f, tone='ok' if valid else 'warn', count=False))
    except Exception as e:
        q.put(card('Number details', f'Could not parse this number ({str(e)[:80]}).', group='Number',
                   tag='phone', icon='fa-phone', tone='warn', count=False))

    q.put(card('Quick links', group='Number', tag='phone', icon='fa-link', count=False,
               links=[('WhatsApp', f'https://wa.me/{digits}'), ('Telegram', f'https://t.me/+{digits}'),
                      ('Google', f'https://www.google.com/search?q=%22%2B{digits}%22')],
               copy=f'https://wa.me/{digits}'))

    # Check breach metadata before the platform scan so it is available even
    # if phonsint is missing, fails, or times out.
    q.put(msg_status('Checking phone breach exposure'))
    q.put(json.dumps(lookup_phone_breaches(target)))

    # ── phonsint: which platforms know this number ──
    cmd = tool_cmd('phonsint', 'phonsint')
    if not cmd:
        q.put(card('phonsint is not installed', 'Install it on the server with: pip install phonsint',
                   group='Accounts found', icon='fa-triangle-exclamation', tone='bad', count=False))
        return {'found': 0}
    rows, timed_out = run_json_tool(cmd + [f'--phone={target}', '-t', '12'], q, 'Checking platforms', PHONE_SCAN_TIMEOUT)
    if timed_out:
        q.put(card('Platform check timed out', 'The platform check took too long. Try again in a moment.',
                   group='Accounts found', icon='fa-clock', tone='warn', count=False))
        return {'found': 0}
    if rows is None:
        q.put(card('Platform check failed', 'phonsint returned no report. Try again shortly.',
                   group='Accounts found', icon='fa-triangle-exclamation', tone='bad', count=False))
        return {'found': 0}
    found = found_results(rows)
    for r in found:
        c = json.loads(account_card(r, 'phone'))
        c['group'] = 'Accounts found'
        q.put(json.dumps(c))
    checked = sum(1 for r in rows if _label(r) in ('found', 'not found', 'taken', 'available', 'registered', 'not registered'))
    failed  = sum(1 for r in rows if _label(r) == 'error')
    return {'found': len(found), 'checked': checked, 'failed': failed}

SCANNERS = {'email': scan_email, 'username': scan_username, 'domain': scan_domain, 'phone': scan_phone}

# ============================================================
#  JOB SCHEDULER  (bounded concurrency + a real queue)
# ============================================================
jobs = {}      # job_id -> {'q','mode','target','ip','ua','state'}
pending = deque()

def _launch(job_id):
    """Caller holds request_lock and has already reserved a slot."""
    jobs[job_id]['state'] = 'running'
    threading.Thread(target=run_job, args=(job_id,), daemon=True).start()

def _slot_free():
    global active_requests
    with request_lock:
        active_requests -= 1
        while pending and active_requests < MAX_CONCURRENT_REQUESTS:
            nxt = pending.popleft()
            if nxt in jobs and jobs[nxt]['state'] == 'queued':
                active_requests += 1
                _launch(nxt)

def run_job(job_id):
    job = jobs[job_id]
    q, mode, target = job['q'], job['mode'], job['target']
    t0, res = time.time(), {'found': 0}
    try:
        res = SCANNERS[mode](target, q) or res
    except Exception:
        app.logger.exception('scan failed: %s', mode)
        q.put(card('Scan failed', 'Something went wrong while scanning. Try again in a moment.',
                   icon='fa-triangle-exclamation', tone='bad', count=False))
    finally:
        res['elapsed'] = round(time.time() - t0, 1)
        q.put(msg_summary(**res))
        q.put('__DONE__')
        db_log_scan(job['ip'], mode, target, job['ua'], res.get('found', 0))
        job['state'] = 'done'
        _slot_free()
        threading.Timer(600, lambda: jobs.pop(job_id, None)).start()

@app.after_request
def sec_headers(r):
    r.headers['X-Content-Type-Options'] = 'nosniff'
    r.headers['X-Frame-Options'] = 'DENY'
    r.headers['X-XSS-Protection'] = '1; mode=block'
    r.headers['Referrer-Policy'] = 'no-referrer'
    return r

@app.route('/')
def index():
    return render_template('index.html', notices=get_active_notices())

# ============================================================
#  PROPELLERADS VERIFICATION / SERVICE WORKER
#  PropellerAds requires sw.js to be available at the site root:
#  https://your-domain.com/sw.js
#  Keep the actual sw.js file beside app.py in the deployed project.
# ============================================================
@app.route('/sw.js')
def propeller_sw():
    return send_from_directory(
        os.path.dirname(os.path.abspath(__file__)),
        'sw.js',
        mimetype='application/javascript'
    )

# ============================================================
#  BLOG — SEO content pages
# ============================================================
BLOG_POSTS = {
    'what-is-osint': {
        'title': 'What Is OSINT? A Practical Guide to Open Source Intelligence | SHADOWTRACE',
        'description': 'Learn what OSINT (Open Source Intelligence) is, where the data comes from, and how tools like SHADOWTRACE automate passive reconnaissance.',
        'tag': 'Guide',
        'excerpt': 'What OSINT actually is, where the data comes from, and how it is used in security research and personal audits.',
    },
    'email-osint-guide': {
        'title': "Email OSINT: How to Check What's Exposed About an Email Address | SHADOWTRACE",
        'description': 'A practical guide to email OSINT — what a scan can reveal, why it matters for your security, and how to do it responsibly.',
        'tag': 'Guide',
        'excerpt': 'What an email OSINT scan can reveal, why it matters for phishing prevention, and how to check your own exposure.',
    },
    'reduce-digital-footprint': {
    'title': '7 Ways to Reduce Your Digital Footprint in 2026 | SHADOWTRACE',
    'description': 'Seven practical steps to shrink your public digital footprint, from auditing your exposure to enabling two-factor authentication.',
    'tag': 'Checklist',
    'excerpt': 'A practical checklist for shrinking your public digital footprint, starting with a free self-audit.',
    },
    'how-shadowtrace-works': {
        'title': 'How SHADOWTRACE Works: Passive OSINT Under the Hood | SHADOWTRACE',
        'description': 'A deep dive into how SHADOWTRACE performs passive OSINT — from user-scanner email checks to DNS enumeration, username probing, and phone account discovery.',
        'tag': 'Technical',
        'excerpt': 'How each of the four intelligence modes works behind the scenes — the tools, APIs, and methodology powering SHADOWTRACE.',
    },
}

@app.route('/blogs')
def blog_index():
    posts = [{'slug': slug, **data} for slug, data in BLOG_POSTS.items()]
    return render_template('blog/index.html',
        title='SHADOWTRACE Blog — OSINT Guides & Digital Footprint Tips',
        description='Practical guides on OSINT, digital footprint hygiene, and how to use SHADOWTRACE.',
        canonical='https://shadowtrace.tech/blogs',
        jsonld=None, posts=posts)

@app.route('/blogs/<slug>')
def blog_post(slug):
    post = BLOG_POSTS.get(slug)
    if not post:
        return redirect('/blogs')
    jsonld = json.dumps({
        "@context": "https://schema.org",
        "@type": "Article",
        "headline": post['title'],
        "description": post['description'],
        "url": f"https://shadowtrace.tech/blogs/{slug}",
        "publisher": {"@type": "Organization", "name": "SHADOWTRACE"}
    })
    return render_template(f'blog/{slug}.html',
        title=post['title'], description=post['description'],
        canonical=f'https://shadowtrace.tech/blogs/{slug}', jsonld=jsonld)

@app.route('/robots.txt')
def robots_txt():
    body = (
        "User-agent: *\n"
        "Allow: /\n"
        f"Disallow: /{ADMIN_PREFIX}\n"
        "Sitemap: https://shadowtrace.tech/sitemap.xml\n"
    )
    return Response(body, mimetype='text/plain')

@app.route('/sitemap.xml')
def sitemap_xml():
    urls = ['/', '/blogs'] + [f'/blogs/{slug}' for slug in BLOG_POSTS]
    items = ''.join(
        f'<url><loc>https://shadowtrace.tech{u}</loc></url>' for u in urls
    )
    xml = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{items}</urlset>'
    return Response(xml, mimetype='application/xml')

@app.route('/start', methods=['POST'])
def start():
    global active_requests
    ip = get_real_ip()
    ua = request.headers.get('User-Agent', '')[:300]

    if not check_ip_rate_limit(ip):
        db_log_block(ip, 'Rate limit exceeded')
        return jsonify({'status': 'error', 'message': 'Rate limit exceeded. Try again in a minute.'}), 429, {'Retry-After': str(IP_REQUEST_WINDOW)}

    data   = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({'status': 'error', 'message': 'Invalid request'}), 400
    mode_v = str(data.get('mode', ''))
    ok, result = validate_target(mode_v, str(data.get('target', '')))
    if not ok:
        return jsonify({'status': 'error', 'message': result})

    if mode_v == 'phone' and data.get('phone_consent') is not True:
        return jsonify({'status': 'error', 'message': 'Confirm that you own the number or have permission to scan it.'}), 400

    job_id = str(uuid.uuid4())
    jobs[job_id] = {'q': queue.Queue(), 'mode': mode_v, 'target': result, 'ip': ip, 'ua': ua, 'state': 'queued'}

    with request_lock:
        if active_requests >= MAX_CONCURRENT_REQUESTS:
            if len(pending) >= 32:
                jobs.pop(job_id, None)
                return jsonify({'status': 'error', 'message': 'Server busy. Try again shortly.'}), 503, {'Retry-After': '15'}
            pending.append(job_id)
            return jsonify({'status': 'queued', 'job_id': job_id, 'queue_position': len(pending)})
        active_requests += 1
        _launch(job_id)
    return jsonify({'status': 'started', 'job_id': job_id})


@app.route('/queue-status/<job_id>')
def queue_status(job_id):
    with request_lock:
        job = jobs.get(job_id)
        if not job or job['ip'] != get_real_ip():
            return jsonify({'status': 'error', 'message': 'Job not found'}), 404
        if job['state'] == 'queued':
            pos = list(pending).index(job_id) + 1 if job_id in pending else 1
            return jsonify({'status': 'queued', 'queue_position': pos})
        return jsonify({'status': 'started'})


@app.route('/stream/<job_id>')
def stream(job_id):
    job = jobs.get(job_id)
    if not job or job['ip'] != get_real_ip():
        return jsonify({'status': 'error', 'message': 'Job not found'}), 404
    def gen():
        job = jobs.get(job_id)
        if not job:
            yield 'data: __DONE__\n\n'
            return
        q, idle = job['q'], 0
        while True:
            try:
                m = q.get(timeout=15)
                idle = 0
                if m == '__DONE__':
                    yield 'data: __DONE__\n\n'
                    break
                yield f'data: {m}\n\n'
            except queue.Empty:
                idle += 15
                if idle >= 180:
                    yield 'data: __DONE__\n\n'
                    break
                yield ': ping\n\n'
    return Response(gen(), mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})


# ============================================================
#  ROUTES — ADMIN (hidden, unlisted)
# ============================================================
import secrets as _secrets

def _admin_authenticated():
    sid = session.get('admin_sid')
    if not sid:
        return False
    with sqlite3.connect(DB_PATH) as con:
        row = con.execute('SELECT expires FROM admin_sessions WHERE sid=?',(sid,)).fetchone()
    if not row or row[0] <= time.time():
        session.clear()
        return False
    return True

@app.before_request
def _protect_admin():
    if request.path.rstrip('/') != '/' + ADMIN_PREFIX and not request.path.startswith('/' + ADMIN_PREFIX + '/'):
        return
    if not ADMIN_ENABLED:
        abort(404)
    # Only trust forwarded scheme when the deployment explicitly configures its proxy.
    secure = request.is_secure or (TRUSTED_PROXY_HOPS > 0 and request.headers.get('X-Forwarded-Proto','').split(',')[-1].strip() == 'https')
    if not secure and request.remote_addr not in ('127.0.0.1','::1'):
        abort(403)

@app.after_request
def _admin_headers(response):
    if request.path.rstrip('/') == '/' + ADMIN_PREFIX or request.path.startswith('/' + ADMIN_PREFIX + '/'):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        if not ADMIN_LOCAL:
            response.headers['Strict-Transport-Security'] = 'max-age=31536000'
    return response

def _reserve_login_attempt():
    now = time.time()
    buckets = [('ip:'+get_real_ip(),5,900), ('global',30,900)]
    with sqlite3.connect(DB_PATH, timeout=10) as con:
        con.execute('BEGIN IMMEDIATE')
        con.execute('DELETE FROM admin_attempts WHERE ts <= ?', (now-900,))
        for bucket, limit, window in buckets:
            count, oldest = con.execute('SELECT COUNT(*), MIN(ts) FROM admin_attempts WHERE bucket=? AND ts>?',(bucket, now-window)).fetchone()
            if count >= limit:
                return max(1,int(oldest+window-now)+1)
        con.executemany('INSERT INTO admin_attempts VALUES (?,?)',[(b,now) for b,_,_ in buckets])
    return 0

def _get_csrf():
    if '_csrf' not in session:
        session['_csrf'] = _secrets.token_hex(16)
    return session['_csrf']

def _admin_stats():
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    today = datetime.datetime.utcnow().strftime('%Y-%m-%d')
    stats = {
        'total':      cur.execute('SELECT COUNT(*) FROM scans').fetchone()[0],
        'today':      cur.execute('SELECT COUNT(*) FROM scans WHERE ts LIKE ?', (today+'%',)).fetchone()[0],
        'today_date': today,
        'unique_ips': cur.execute('SELECT COUNT(DISTINCT ip) FROM scans').fetchone()[0],
        'blocks':     cur.execute('SELECT COUNT(*) FROM rate_blocks').fetchone()[0],
        'emails':     cur.execute("SELECT COUNT(*) FROM scans WHERE mode='email'").fetchone()[0],
        'countries':  cur.execute("SELECT COUNT(DISTINCT country_code) FROM scans WHERE country_code NOT IN ('LO','XX')").fetchone()[0],
    }
    con.close()
    return stats

def _admin_scans(limit=500):
    con = sqlite3.connect(DB_PATH)
    rows = con.execute('SELECT id,ts,ip,mode,target,ua,result_ct,country,country_code FROM scans ORDER BY id DESC LIMIT ?', (limit,)).fetchall()
    con.close()
    return rows

def _admin_blocks(limit=500):
    con = sqlite3.connect(DB_PATH)
    rows = con.execute('SELECT id,ts,ip,msg,country,country_code FROM rate_blocks ORDER BY id DESC LIMIT ?', (limit,)).fetchall()
    con.close()
    return rows

def _admin_ip_summary():
    con = sqlite3.connect(DB_PATH)
    rows = con.execute('''
        SELECT ip,
               COUNT(*) as total,
               SUM(CASE WHEN mode='email' THEN 1 ELSE 0 END),
               SUM(CASE WHEN mode='phone' THEN 1 ELSE 0 END),
               SUM(CASE WHEN mode='domain' THEN 1 ELSE 0 END),
               SUM(CASE WHEN mode='username' THEN 1 ELSE 0 END),
               MAX(ts),
               MAX(country), MAX(country_code)
        FROM scans GROUP BY ip ORDER BY total DESC LIMIT 200
    ''').fetchall()
    con.close()
    return rows

def _admin_countries():
    """Usage ranking by country: scans, unique IPs, share, last seen."""
    con = sqlite3.connect(DB_PATH)
    rows = con.execute('''
        SELECT COALESCE(country_code,'XX'), COALESCE(MAX(country),'Pending lookup'),
               COUNT(*) AS total, COUNT(DISTINCT ip), MAX(ts),
               SUM(CASE WHEN mode='email' THEN 1 ELSE 0 END),
               SUM(CASE WHEN mode='phone' THEN 1 ELSE 0 END),
               SUM(CASE WHEN mode='domain' THEN 1 ELSE 0 END),
               SUM(CASE WHEN mode='username' THEN 1 ELSE 0 END)
        FROM scans GROUP BY COALESCE(country_code,'XX') ORDER BY total DESC
    ''').fetchall()
    con.close()
    grand = sum(r[2] for r in rows) or 1
    top = rows[0][2] if rows else 1
    return [{'rank': i + 1, 'code': r[0], 'name': r[1], 'flag': geoip.flag(r[0]),
             'total': r[2], 'ips': r[3], 'last': r[4],
             'email': r[5], 'phone': r[6], 'domain': r[7], 'username': r[8],
             'pct': round(r[2] * 100 / grand, 1), 'bar': round(r[2] * 100 / top)}
            for i, r in enumerate(rows)]

def _export_csv(table):
    import csv, io
    con = sqlite3.connect(DB_PATH)
    if table == 'scans':
        rows = con.execute('SELECT id,ts,ip,country,country_code,mode,target,ua,result_ct FROM scans ORDER BY id DESC').fetchall()
        header = ['id','ts','ip','country','country_code','mode','target','ua','result_ct']
    elif table == 'blocks':
        rows = con.execute('SELECT id,ts,ip,country,country_code,msg FROM rate_blocks ORDER BY id DESC').fetchall()
        header = ['id','ts','ip','country','country_code','msg']
    elif table == 'ips':
        rows = _admin_ip_summary()
        header = ['ip','total','email','phone','domain','username','last_seen','country','country_code']
    elif table == 'countries':
        rows = [(c['rank'], c['name'], c['code'], c['total'], c['ips'], c['pct'], c['email'], c['phone'],
                 c['domain'], c['username'], c['last']) for c in _admin_countries()]
        header = ['rank','country','code','scans','unique_ips','share_pct','email','phone','domain','username','last_seen']
    else:
        con.close()
        return None, None
    con.close()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue(), table

@app.route(f'/{ADMIN_PREFIX}', methods=['GET', 'POST'])
@app.route(f'/{ADMIN_PREFIX}/', methods=['GET', 'POST'])
def admin_panel():
    logged_in = _admin_authenticated()
    error = None
    csrf_token = _get_csrf()
    if request.method == 'POST':
        if not hmac.compare_digest(request.form.get('csrf',''), csrf_token):
            abort(403)
        if not logged_in:
            retry = _reserve_login_attempt()
            if retry:
                return render_template('admin.html', logged_in=False, error='Too many attempts. Try again later.', csrf_token=csrf_token), 429, {'Retry-After': str(retry)}
            uname = request.form.get('username', '')
            passw = request.form.get('password', '')
            if len(passw) <= 1024 and len(uname) <= 256 and check_password_hash(ADMIN_PASSWORD_HASH, passw) and hmac.compare_digest(uname.encode(), ADMIN_USERNAME.encode()):
                session.clear()
                sid = secrets.token_urlsafe(32)
                with sqlite3.connect(DB_PATH) as con:
                    con.execute('DELETE FROM admin_sessions WHERE expires <= ?', (time.time(),))
                    con.execute('INSERT INTO admin_sessions VALUES (?,?)', (sid,time.time()+1800))
                session['admin_sid'] = sid
                session.permanent = True
                return redirect(f'/{ADMIN_PREFIX}')
            error = 'Invalid credentials'
        else:
            action = request.form.get('action')
            if action == 'logout':
                with sqlite3.connect(DB_PATH) as con:
                    con.execute('DELETE FROM admin_sessions WHERE sid=?',(session.get('admin_sid'),))
                session.clear()
            elif action in ('clear_scans','clear_blocks'):
                with sqlite3.connect(DB_PATH) as con:
                    con.execute('DELETE FROM scans' if action == 'clear_scans' else 'DELETE FROM rate_blocks')
            else:
                abort(400)
            return redirect(f'/{ADMIN_PREFIX}')
    if not logged_in:
        return render_template('admin.html', logged_in=False, error=error, csrf_token=csrf_token), (401 if error else 200)

    # Handle export
    export = request.args.get('export')
    if export:
        csv_data, fname = _export_csv(export)
        if csv_data:
            return Response(csv_data, mimetype='text/csv',
                headers={'Content-Disposition': f'attachment;filename=shadowtrace_{fname}.csv'})

    geoip.backfill(DB_PATH)  # fills country for rows logged before geo support
    return render_template('admin.html',
        logged_in=True,
        countries=_admin_countries(),
        flag=geoip.flag,
        csrf_token=csrf_token,
        stats=_admin_stats(),
        scans=_admin_scans(),
        blocks=_admin_blocks(),
        ip_summary=_admin_ip_summary(),
        all_notices=get_all_notices(),
        notice_colors=NOTICE_COLORS,
        notice_action=f'/{ADMIN_PREFIX}/notice/save',
        notice_toggle_url=f'/{ADMIN_PREFIX}/notice/toggle/',
        notice_delete_url=f'/{ADMIN_PREFIX}/notice/delete/'
    )


@app.route(f'/{ADMIN_PREFIX}/notice/save', methods=['POST'])
def admin_notice_save():
    if not _admin_authenticated():
        return redirect(f'/{ADMIN_PREFIX}')
    if not hmac.compare_digest(request.form.get('csrf', ''), _get_csrf()):
        return redirect(f'/{ADMIN_PREFIX}?tab=notices')

    nid     = request.form.get('id', '').strip()
    heading = request.form.get('heading', '').strip()[:120]
    content = request.form.get('content', '').strip()[:600]
    link    = request.form.get('link_url', '').strip()[:300]
    if link and not re.match(r'^https?://', link, re.I):
        link = ''  # reject unsafe / non-http(s) link schemes
    color_key = request.form.get('color_key', 'cyan')
    if color_key not in NOTICE_COLORS:
        color_key = 'cyan'
    active = 1 if request.form.get('active') == '1' else 0

    if heading and content:
        con = sqlite3.connect(DB_PATH)
        if nid.isdigit():
            con.execute('UPDATE notices SET heading=?,content=?,link_url=?,color_key=?,active=? WHERE id=?',
                        (heading, content, link, color_key, active, nid))
        else:
            con.execute('INSERT INTO notices (heading,content,link_url,color_key,active,created_at) VALUES (?,?,?,?,?,?)',
                        (heading, content, link, color_key, active, datetime.datetime.utcnow().isoformat()))
        con.commit()
        con.close()
    return redirect(f'/{ADMIN_PREFIX}?tab=notices')


@app.route(f'/{ADMIN_PREFIX}/notice/toggle/<int:nid>', methods=['POST'])
def admin_notice_toggle(nid):
    if not _admin_authenticated():
        return redirect(f'/{ADMIN_PREFIX}')
    if not hmac.compare_digest(request.form.get('csrf',''), _get_csrf()): abort(403)
    con = sqlite3.connect(DB_PATH)
    con.execute('UPDATE notices SET active = 1-active WHERE id=?', (nid,))
    con.commit()
    con.close()
    return redirect(f'/{ADMIN_PREFIX}?tab=notices')


@app.route(f'/{ADMIN_PREFIX}/notice/delete/<int:nid>', methods=['POST'])
def admin_notice_delete(nid):
    if not _admin_authenticated():
        return redirect(f'/{ADMIN_PREFIX}')
    if not hmac.compare_digest(request.form.get('csrf',''), _get_csrf()): abort(403)
    con = sqlite3.connect(DB_PATH)
    con.execute('DELETE FROM notices WHERE id=?', (nid,))
    con.commit()
    con.close()
    return redirect(f'/{ADMIN_PREFIX}?tab=notices')

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=False, host='0.0.0.0', port=port, threaded=True)
