"""Offline tests: no real phone numbers are sent to any service."""
import json
import queue
import re
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import ast

import requests
import phone_breaches as pb

SAMPLE = {
    'success': True, 'found': 132,
    'fields': ['name', 'state', 'first_name', 'address', 'zip', 'city', 'title',
               'dob', 'phone', 'id', 'ip', 'password', 'country', 'last_name', 'username'],
    'sources': [{'name': n, 'date': d} for n, d in [
        ('Zacks.com (2024)', '2024-06'), ('Instagram.com', '2026-01'),
        ('Moneycontrol.com', ''), ('Vietnamairlines.com', '2025-06'),
        ('Zacks.com', '2020-05'), ('Lendenclub.com', '2023-12'),
        ('1Win', '2024-11'), ('Peopledatalabs.com', '2015-01'),
        ('1Win Partners', '2024-11'), ('Qantas.com', '2025-06'),
        ('Crunchbase.com', '2026-01'), ('Questel.com', '2026-07'),
        ('Zynga.com', '2019-09'), ('Lumenis.com', '2026-07'),
        ('Abrigo.com', '2026-04'), ('Reddoorz.com', '2020-09'),
        ('Apollo', '2018-07'), ('Getbumpa.com', '2026-01'),
    ]],
}


class BreachTests(unittest.TestCase):
    def test_sample(self):
        result = pb.parse_response(SAMPLE)
        self.assertEqual(result['found'], 132)
        self.assertEqual(len(result['items']), 18)
        self.assertEqual(result['items'][0]['url'], 'https://zacks.com/')
        self.assertEqual(result['items'][2]['date'], '')
        self.assertEqual(result['items'][6]['url'], '')
        self.assertIn('Password', result['fields'])
        self.assertIn('Date of birth', result['fields'])
        self.assertNotIn('data', result['items'][0])

    def test_no_values_or_untrusted_links(self):
        r = pb.parse_response({'success': True, 'found': 2,
            'fields': ['password', 'unknown'], 'password': 'SECRET-VALUE',
            'sources': [{'name':'example.com', 'date':'2024-01', 'password':'SECRET-VALUE'},
                        {'name': 'javascript:alert(1)', 'date': 'wrong', 'url': 'https://evil.example'}]})
        self.assertNotIn('SECRET-VALUE', json.dumps(r))
        self.assertEqual(r['items'][1]['url'], '')
        self.assertEqual(r['items'][1]['date'], '')
        self.assertEqual(r['fields'], ['Password', 'Other data types'])

    def test_zero_is_not_error(self):
        self.assertEqual(pb.parse_response({'success': True, 'found': 0})['found'], 0)
        self.assertEqual(pb.parse_response({'success': False, 'error': 'Not found'})['found'], 0)

    def test_bad_payload(self):
        for data in (None, [], {'success': True}, {'success': True, 'found': True},
                     {'success': False, 'error': 'Too many requests'}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                pb.parse_response(data)

    def test_request_uses_normalized_number(self):
        response = Mock(status_code=200)
        response.json.return_value = SAMPLE
        with patch.object(pb.requests, 'get', return_value=response) as get, patch.object(pb.time, 'sleep'):
            r = pb.lookup_phone_breaches('+1 (202) 555-0100')
        self.assertEqual(r['found'], 132)
        self.assertEqual(get.call_args.args[0], pb.API_URL)
        self.assertEqual(get.call_args.kwargs['params'], {'check': '12025550100'})
        self.assertFalse(get.call_args.kwargs['allow_redirects'])

    def test_rate_limit_timeout_and_bad_json_are_not_clear_results(self):
        for status in (429, 500, 302, 403):
            with patch.object(pb.requests, 'get', return_value=Mock(status_code=status)), patch.object(pb.time, 'sleep'):
                result = pb.lookup_phone_breaches('+12025550100')
                self.assertIsNone(result['found'])
                self.assertTrue(result['error'])
        with patch.object(pb.requests, 'get', side_effect=requests.Timeout('sensitive')), patch.object(pb.time, 'sleep'):
            r = pb.lookup_phone_breaches('+12025550100')
            self.assertNotIn('sensitive', r['error'])
            self.assertIsNone(r['found'])
        response = Mock(status_code=200)
        response.json.side_effect = ValueError('invalid JSON')
        with patch.object(pb.requests, 'get', return_value=response), patch.object(pb.time, 'sleep'):
            self.assertTrue(pb.lookup_phone_breaches('+12025550100')['error'])

    def test_phone_scanner_emits_breaches_even_if_phonsint_missing(self):
        # Load the scanner function without initializing unrelated Flask/admin
        # services. Stub external platform tools and the metadata provider.
        tree = ast.parse(Path('app.py').read_text())
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'scan_phone')
        fake = {'re':re, 'json':json, 'card':lambda *args, **kw: '{}',
                'msg_status':lambda *args: '{}', 'PHONE_TYPES':{},
                'lookup_phone_breaches': lambda _:pb.parse_response(SAMPLE),
                'tool_cmd':lambda *args: None}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), 'app.py', 'exec'), fake)
        q = queue.Queue()
        self.assertEqual(fake['scan_phone']('+12025550100', q)['found'], 0)
        self.assertTrue(any(json.loads(x).get('provider') == 'LeakCheck' for x in q.queue))


if __name__ == '__main__':
    unittest.main()
