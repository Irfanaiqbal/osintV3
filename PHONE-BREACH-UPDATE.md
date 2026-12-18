# Phone breach exposure — LeakCheck

The existing phone scanner now checks LeakCheck's public API in addition to
number details and Phonsint account discovery. No additional pip dependency,
curl executable or API key is needed for this integration.

- Enter a phone number with a country code (e.g. +1 202 555 0100).
- Confirm permission and consent to the third-party lookup, then scan.
- ShadowTrace removes formatting and the plus sign for the public API GET.
- Matching records and listed breach sources are shown separately. For example,
  the provided fixture yields 132 matching records across 18 listed sources.
  Records are not necessarily separate breach incidents.
- Exposed fields are shown as combined, human-readable data categories across
  the matches. The API does not supply a per-source category breakdown.
- Sources with domain-form names link to the reported domain via HTTPS.
  Name-only sources have no verified website in the response and are displayed
  as text rather than guessing a destination. Links are external; verify
  the current site before entering any information.
- Unknown dates, zero matches, API errors, timeouts, and rate limiting are handled
  separately. No matches is not proof of safety.
- The existing JSON export and copy-list actions include the new breach metadata.
- Email breach checks continue to use XposedOrNot.
- No raw leaked personal values are requested or displayed. Existing scan
  target logging and local history remain unchanged. Review these practices
  (and third-party scripts loaded by the existing site) before public deployment.
  Consent is self-attestation, not proof of ownership; use only for authorized
  checks. Existing admin security guidance is in SECURITY-UPDATE.md.

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Existing Render/Gunicorn setup is unchanged.

## Offline tests

```bash
python3 -m unittest discover -s tests -v
node --check static/js/main.js
node tests/test_breach_ui.cjs
python3 -m py_compile app.py phone_breaches.py
```

These use mocked API responses and a DOM stub (UI logic, not visual rendering).
No real number was queried during development. Live API availability and
whole-app deployment behavior should be verified on your own authorized test
number after installing requirements.
