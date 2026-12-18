# Night Atlas
Run: pip install -r requirements.txt; python app.py.
Set ADMIN_USER, ADMIN_PASS, ADMIN_SECRET_KEY and ADMIN_PREFIX to secure values before deploying. TRUSTED_PROXY_HOPS defaults to 0; set it to the verified count of trusted reverse proxies in production, otherwise all proxied clients may share a rate limit. In-memory queue/limits require a single Gunicorn worker as configured.
Email results include a separate link to LeakCheck for self-checking; no automated breach-data API integration was added. Existing scanners remain unchanged.
Tests: Python compilation, Jinja parsing, JavaScript syntax, isolated rate limit boundary and expiration. Chromium browser navigation was blocked by environment policy; no end-to-end/live scanning tests performed. Flask and WHOIS dependencies are missing in this environment.
