"""Public LeakCheck metadata lookup for authorized phone-number self-audits."""
import re
import threading
import time

import requests

API_URL = 'https://leakcheck.io/api/public'
FIELD_LABELS = {
    'name': 'Name', 'first_name': 'First name', 'last_name': 'Last name',
    'full_name': 'Full name', 'state': 'State / province', 'address': 'Address',
    'zip': 'Postal code', 'zip_code': 'Postal code', 'city': 'City',
    'title': 'Title', 'dob': 'Date of birth', 'birth_date': 'Date of birth',
    'phone': 'Phone number', 'phone_number': 'Phone number',
    'id': 'Identifier', 'ip': 'IP address', 'ip_address': 'IP address',
    'password': 'Password', 'password_hash': 'Password hash',
    'country': 'Country', 'username': 'Username', 'email': 'Email address',
    'gender': 'Gender', 'company': 'Company', 'occupation': 'Occupation',
    'website': 'Website', 'social': 'Social media information',
}
# Only use a domain explicitly supplied as the source's name (optionally
# followed by a year). Never guess a domain for a name-only source.
DOMAIN_SOURCE = re.compile(
    r'((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?:\s*\(\d{4}\))?',
    re.IGNORECASE,
)
DATE_FORMAT = re.compile(r'\d{4}(?:-(?:0[1-9]|1[0-2])(?:-(?:0[1-9]|[12]\d|3[01]))?)?')
_request_lock = threading.Lock()
_next_request = 0.0


def _result(items=None, found=None, fields=None, error=''):
    return {'type': 'breaches', 'provider': 'LeakCheck', 'items': items or [],
            'found': found, 'fields': fields or [], 'error': error}


def parse_response(data):
    """Expose only source metadata, counts and category labels, never leak values."""
    if not isinstance(data, dict):
        raise ValueError('Invalid response')
    if data.get('success') is not True:
        # Do not mistake upstream failures or a rate limit for a clean result.
        error = data.get('error')
        if data.get('success') is False and isinstance(error, str) and error.strip().casefold() in {
            'not found', 'no results found', 'no results', 'not_found',
        }:
            return _result(found=0)
        raise ValueError('Lookup unsuccessful')
    found = data.get('found')
    if type(found) is not int or found < 0:
        raise ValueError('Invalid record count')
    if found == 0:
        return _result(found=0)

    sources = data.get('sources', [])
    if not isinstance(sources, list):
        raise ValueError('Invalid sources')
    items, seen = [], set()
    for entry in sources:
        if not isinstance(entry, dict) or not isinstance(entry.get('name'), str):
            continue
        name = entry['name'].strip()[:200]
        if not name:
            continue
        raw_date = entry.get('date')
        date = raw_date if isinstance(raw_date, str) and DATE_FORMAT.fullmatch(raw_date) else ''
        key = (name.casefold(), date)
        if key in seen:
            continue
        seen.add(key)
        match = DOMAIN_SOURCE.fullmatch(name)
        domain = match.group(1).lower() if match else ''
        if len(domain) > 253:
            domain = ''
        items.append({'name': name, 'date': date, 'domain': domain,
                      'url': 'https://' + domain + '/' if domain else ''})
    raw_fields = data.get('fields', [])
    if not isinstance(raw_fields, list):
        raise ValueError('Invalid fields')
    fields = []
    unknown_fields = False
    for field in raw_fields:
        if not isinstance(field, str):
            continue
        label = FIELD_LABELS.get(field.lower().strip())
        if label and label not in fields:
            fields.append(label)
        elif not label:
            unknown_fields = True
    if unknown_fields:
        fields.append('Other data types')
    return _result(items=items, found=found, fields=fields)


def lookup_phone_breaches(target):
    """Equivalent to curl's public API GET, using the existing requests dependency."""
    global _next_request
    number = re.sub(r'[^0-9]', '', target)
    if not 8 <= len(number) <= 15:
        return _result(error='Enter a valid international phone number to check breach exposure.')
    try:
        # Gunicorn uses one worker. Space requests across its scan threads,
        # and avoid retry storms if the provider rate-limits us.
        with _request_lock:
            time.sleep(max(0, _next_request - time.monotonic()))
            _next_request = time.monotonic() + 1.1
        response = requests.get(
            API_URL, params={'check': number},
            headers={'Accept': 'application/json', 'User-Agent': 'ShadowTrace/1.0'},
            timeout=(4, 8), allow_redirects=False,
        )
        if response.status_code == 429:
            return _result(error='LeakCheck is receiving too many requests. Try again later.')
        if response.status_code not in (200, 404):
            return _result(error='LeakCheck is temporarily unavailable. Try again later.')
        result = parse_response(response.json())
        if response.status_code == 404 and result['found'] != 0:
            return _result(error='LeakCheck is temporarily unavailable. Try again later.')
        return result
    except (requests.RequestException, ValueError):
        # Don't log the exception or URL: both may contain the searched number.
        return _result(error='LeakCheck could not complete the breach check. Try again later.')
