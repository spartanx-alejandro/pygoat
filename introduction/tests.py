from io import BytesIO
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase
from django.urls import resolve, reverse
from PIL import Image

from . import image_lab


class A9ImageLabTests(SimpleTestCase):
    def setUp(self):
        self.url = reverse("A9 LAb 2")

    @staticmethod
    def _png():
        with BytesIO() as buffer, Image.new("RGB", (2, 2), (120, 40, 20)) as image:
            image.save(buffer, format="PNG")
            return SimpleUploadedFile("sample.png", buffer.getvalue(), "image/png")

    def test_route_uses_hardened_view(self):
        self.assertIs(resolve(self.url).func, image_lab.a9_lab2)

    def test_anonymous_request_redirects(self):
        response = self.client.get(self.url)
        self.assertRedirects(response, reverse("login"), fetch_redirect_response=False)

    @patch("django.contrib.auth.get_user")
    def test_authenticated_upload_and_csrf(self, get_user):
        get_user.return_value.is_authenticated = True
        client = Client(enforce_csrf_checks=True)
        page = client.get(self.url)
        self.assertContains(page, 'name="csrfmiddlewaretoken"')
        data = {"operation": "red", "file": self._png()}
        self.assertEqual(client.post(self.url, data).status_code, 403)
        token = client.cookies["csrftoken"].value
        for operation in image_lab.OPERATIONS:
            with self.subTest(operation=operation):
                response = client.post(
                    self.url,
                    {"operation": operation, "file": self._png()},
                    HTTP_X_CSRFTOKEN=token,
                )
                self.assertContains(response, "data:image/jpeg;base64,", count=2)

    @patch("django.contrib.auth.get_user")
    def test_rejects_unknown_operation_and_legacy_field_before_decoding(self, get_user):
        get_user.return_value.is_authenticated = True
        with patch.object(image_lab.Image, "open") as open_image:
            for fields in ({"operation": "unknown"}, {"operation": "red", "function": "red"}):
                with self.subTest(fields=fields):
                    response = self.client.post(self.url, {**fields, "file": self._png()})
                    self.assertContains(response, "Choose a supported image operation.", status_code=400)
            open_image.assert_not_called()

    @patch("django.contrib.auth.get_user")
    def test_rejects_invalid_image(self, get_user):
        get_user.return_value.is_authenticated = True
        upload = SimpleUploadedFile("invalid.png", b"not an image", "image/png")
        response = self.client.post(self.url, {"operation": "red", "file": upload})
        self.assertContains(response, "Upload a valid JPEG or PNG image.", status_code=400)
