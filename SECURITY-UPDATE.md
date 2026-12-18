# Admin deployment

The source contains local fallback admin credentials so a fresh checkout is accessible. Override `ADMIN_USER`, `ADMIN_SECRET_KEY` (at least 32 random characters), and preferably `ADMIN_PASSWORD_HASH` (Werkzeug scrypt hash) before a public deployment. `ADMIN_PASS` is supported for migration but is hashed at process startup; remove it after configuring the hash.

Generate values locally after installing requirements:

```
python -c 'import secrets; print(secrets.token_hex(32))'
python -c 'from werkzeug.security import generate_password_hash; from getpass import getpass; print(generate_password_hash(getpass()))'
```

Set TRUSTED_PROXY_HOPS only to the verified number of trusted reverse proxies that sanitize forwarding headers. Do not expose the origin directly when trusting those headers. On Render, confirm HTTPS forwarding and proxy configuration; keep ADMIN_LOCAL_DEV unset. For loopback-only local testing, set ADMIN_LOCAL_DEV=1 and open 127.0.0.1. Do not use this setting on public deployments. A persistent SQLite volume is needed for login-attempt and session persistence across restarts. Global throttling can temporarily block legitimate admins during an attack; consider upstream rate limiting and MFA for production.

Email scans query XposedOrNot's public `check-email` and `breach-analytics` endpoints and display matching breach metadata. Existing scan logging is unchanged; review retention and access to personal information separately.

Validation includes Python and JavaScript syntax, XposedOrNot response parsing, Phonsint enriched-field rendering, and a complete local admin login through Flask's test client.
