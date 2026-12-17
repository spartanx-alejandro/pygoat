import json
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

from django.conf import settings
from django.middleware.csrf import get_token
from django.test import RequestFactory, SimpleTestCase, override_settings

from .mitre import mitre_lab_17_api


@override_settings(MITRE_LAB_17_ALLOWED_IPS=('192.0.2.10', '2001:db8::10'))
class MitreLab17Tests(SimpleTestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.url = '/mitre/17/lab/api'
        process = patch('introduction.mitre.subprocess.run')
        self.run_scan = process.start()
        self.addCleanup(process.stop)

    def post(self, data, *, authenticated=True, csrf=True):
        request = self.factory.post(self.url, data)
        request.user = SimpleNamespace(is_authenticated=authenticated)
        if csrf:
            request.META[settings.CSRF_HEADER_NAME] = get_token(request)
            request.COOKIES[settings.CSRF_COOKIE_NAME] = request.META['CSRF_COOKIE']
        return mitre_lab_17_api(request)

    def test_anonymous_request_does_not_launch_scanner(self):
        self.assertEqual(self.post({'ip': '192.0.2.10'}, authenticated=False).status_code, 302)
        self.run_scan.assert_not_called()

    def test_requires_csrf_token(self):
        self.assertEqual(self.post({'ip': '192.0.2.10'}, csrf=False).status_code, 403)
        self.run_scan.assert_not_called()

    def test_requires_post(self):
        request = self.factory.get(self.url)
        request.user = SimpleNamespace(is_authenticated=True)
        self.assertEqual(mitre_lab_17_api(request).status_code, 405)
        self.run_scan.assert_not_called()

    def test_rejects_invalid_or_multiple_targets(self):
        for data in ({}, {'ip': 'not-an-ip'}, {'ip': 'example.test'},
                     {'ip': '192.0.2.0/24'}, {'ip': 'fe80::1%eth0'},
                     {'ip': ['192.0.2.10', '192.0.2.11']}):
            with self.subTest(data=data):
                self.assertEqual(self.post(data).status_code, 400)
        self.run_scan.assert_not_called()

    def test_rejects_unapproved_address(self):
        self.assertEqual(self.post({'ip': '192.0.2.11'}).status_code, 403)
        self.run_scan.assert_not_called()

    @override_settings(MITRE_LAB_17_ALLOWED_IPS=())
    def test_default_deny(self):
        self.assertEqual(self.post({'ip': '192.0.2.10'}).status_code, 403)
        self.run_scan.assert_not_called()

    def test_approved_ipv4_and_ipv6_use_fixed_argv(self):
        self.run_scan.return_value.stdout = 'PORT  STATE  SERVICE\n80/tcp open http\n\nNmap done\n'
        self.run_scan.return_value.stderr = ''
        for ip, argv in (
            ('192.0.2.10', ['nmap', '-n', '192.0.2.10']),
            ('2001:db8:0:0:0:0:0:10', ['nmap', '-n', '-6', '2001:db8::10']),
        ):
            with self.subTest(ip=ip):
                response = self.post({'ip': ip})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(json.loads(response.content)['ports'], ['80/tcp open http'])
                self.run_scan.assert_called_with(
                    argv, shell=False, capture_output=True, text=True,
                    encoding='utf-8', errors='replace', timeout=60, check=True,
                )

    def test_timeout_and_process_failure_return_controlled_errors(self):
        for error, status in (
            (subprocess.TimeoutExpired('nmap', 60), 504),
            (subprocess.CalledProcessError(1, 'nmap'), 502),
            (FileNotFoundError(), 502),
        ):
            with self.subTest(error=error):
                self.run_scan.side_effect = error
                self.assertEqual(self.post({'ip': '192.0.2.10'}).status_code, status)
