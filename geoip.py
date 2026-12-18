"""IP -> country lookup for the admin panel.

Free providers, no API key:
  1. ipwho.is   (HTTPS)
  2. ip-api.com (HTTP, fallback)
Results cached in memory and in SQLite (table ip_geo) so each IP is
looked up once. Private / loopback IPs never leave the server.
"""
import ipaddress, sqlite3, threading, time
import requests

LOCAL = ('LO', 'Local / Private')
UNKNOWN = ('XX', 'Unknown')
_cache = {}
_cache_lock = threading.Lock()
_backfill_lock = threading.Lock()
_TIMEOUT = 4
_UA = {'User-Agent': 'ShadowTrace-Admin/1.0'}


def init(db_path):
    with sqlite3.connect(db_path) as con:
        con.execute('''CREATE TABLE IF NOT EXISTS ip_geo (
            ip TEXT PRIMARY KEY, code TEXT, name TEXT, ts REAL)''')
        for table, col in (('scans', 'country_code'), ('rate_blocks', 'country'),
                           ('rate_blocks', 'country_code')):
            cols = [r[1] for r in con.execute(f'PRAGMA table_info({table})')]
            if col not in cols:
                con.execute(f'ALTER TABLE {table} ADD COLUMN {col} TEXT')


def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global


def flag(code):
    """ISO alpha-2 -> flag emoji. Non-countries get a globe/house."""
    if not code or code == 'XX':
        return '🌐'
    if code == 'LO':
        return '🏠'
    if len(code) != 2 or not code.isalpha():
        return '🌐'
    return ''.join(chr(0x1F1E6 + ord(c) - 65) for c in code.upper())


def _ipwhois(ip):
    r = requests.get(f'https://ipwho.is/{ip}', params={'fields': 'success,country,country_code'},
                     timeout=_TIMEOUT, headers=_UA)
    d = r.json()
    if d.get('success') and d.get('country_code'):
        return d['country_code'].upper(), d.get('country') or d['country_code']
    return None


def _ipapi(ip):
    r = requests.get(f'http://ip-api.com/json/{ip}', params={'fields': 'status,country,countryCode'},
                     timeout=_TIMEOUT, headers=_UA)
    d = r.json()
    if d.get('status') == 'success' and d.get('countryCode'):
        return d['countryCode'].upper(), d.get('country') or d['countryCode']
    return None


def lookup(ip, db_path=None):
    """Return (country_code, country_name). Never raises."""
    if not ip or not is_public(ip):
        return LOCAL
    with _cache_lock:
        if ip in _cache:
            return _cache[ip]
    if db_path:
        try:
            with sqlite3.connect(db_path) as con:
                row = con.execute('SELECT code,name FROM ip_geo WHERE ip=?', (ip,)).fetchone()
            if row and row[0] != 'XX':
                with _cache_lock:
                    _cache[ip] = (row[0], row[1])
                return row[0], row[1]
        except Exception:
            pass
    res = None
    for provider in (_ipwhois, _ipapi):
        try:
            res = provider(ip)
        except Exception:
            res = None
        if res:
            break
    res = res or UNKNOWN
    if res != UNKNOWN:
        with _cache_lock:
            if len(_cache) > 20000:
                _cache.clear()
            _cache[ip] = res
    if db_path:
        try:
            with sqlite3.connect(db_path) as con:
                con.execute('INSERT OR REPLACE INTO ip_geo VALUES (?,?,?,?)', (ip, res[0], res[1], time.time()))
        except Exception:
            pass
    return res


def backfill(db_path, max_ips=40):
    """Fill country for old rows (logged before this feature). Runs in a
    background thread; small batch per call to stay within free API limits."""
    if not _backfill_lock.acquire(blocking=False):
        return
    def work():
        try:
            with sqlite3.connect(db_path) as con:
                ips = [r[0] for r in con.execute(
                    '''SELECT ip FROM scans WHERE country IS NULL OR country='' OR country_code='XX'
                       UNION SELECT ip FROM rate_blocks WHERE country IS NULL OR country='' OR country_code='XX'
                       LIMIT ?''', (max_ips,))]
            for ip in ips:
                code, name = lookup(ip, db_path)
                with sqlite3.connect(db_path) as con:
                    con.execute('UPDATE scans SET country=?, country_code=? WHERE ip=?', (name, code, ip))
                    con.execute('UPDATE rate_blocks SET country=?, country_code=? WHERE ip=?', (name, code, ip))
                time.sleep(1.5)  # ip-api free tier: 45 req/min
        except Exception:
            pass
        finally:
            _backfill_lock.release()
    threading.Thread(target=work, daemon=True).start()
