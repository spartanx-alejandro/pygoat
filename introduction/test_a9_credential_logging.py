from unittest.mock import patch

from django.test import RequestFactory, SimpleTestCase

from introduction.playground.A9.api import log_function_target


class A9CredentialLoggingTests(SimpleTestCase):
    def test_post_does_not_pass_submitted_credentials_to_logger(self):
        request = RequestFactory().post(
            "/2021/discussion/A9/target",
            {"username": "test-user", "password": "dummy-password-for-test"},
        )

        with patch("introduction.playground.A9.api.Log") as logger_type:
            response = log_function_target(request)

        self.assertEqual(response.status_code, 401)
        logger_type.return_value.info.assert_called_once_with(
            "POST authentication attempt"
        )
