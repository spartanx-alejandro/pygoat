"""Image transformations for the A9 upload view, without expression evaluation."""

import base64
from io import BytesIO

from django.shortcuts import redirect, render
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_http_methods
from PIL import Image, ImageChops

TEMPLATE = "Lab/A9/a9_lab2.html"
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_PIXELS = 4_000_000
IMAGE_FORMATS = ("JPEG", "PNG")


def _sum_channels(image):
    red, green, blue = image.split()
    return ImageChops.add(ImageChops.add(red, green), blue)


def _red_minus_green(image):
    red, green, _ = image.split()
    return ImageChops.subtract(red, green)


OPERATIONS = {
    "red": lambda image: image.getchannel("R"),
    "rgb-sum": _sum_channels,
    "red-minus-green": _red_minus_green,
}


def _jpeg_base64(image):
    with BytesIO() as buffer:
        image.save(buffer, format="JPEG")
        return base64.b64encode(buffer.getvalue()).decode("ascii")


def _error(request, message):
    return render(request, TEMPLATE, {"error": message}, status=400)


@require_http_methods(["GET", "POST"])
@csrf_protect
def a9_lab2(request):
    if not request.user.is_authenticated:
        return redirect("login")
    if request.method == "GET":
        return render(request, TEMPLATE)

    # Only exact operation identifiers are accepted. Never parse request text as code.
    operation = OPERATIONS.get(request.POST.get("operation"))
    if operation is None or "function" in request.POST:
        return _error(request, "Choose a supported image operation.")

    upload = request.FILES.get("file")
    if not upload or not 0 < upload.size <= MAX_UPLOAD_BYTES:
        return _error(request, "Upload a JPEG or PNG no larger than 5 MiB.")

    try:
        with Image.open(upload, formats=IMAGE_FORMATS) as source:
            if source.width * source.height > MAX_PIXELS:
                return _error(request, "The image exceeds the 4 megapixel limit.")
            with source.convert("RGB") as original:
                with operation(original) as result:
                    context = {
                        "img_str_ref": _jpeg_base64(original),
                        "img_str": _jpeg_base64(result),
                    }
    except (Image.DecompressionBombError, OSError, ValueError):
        return _error(request, "Upload a valid JPEG or PNG image.")

    return render(request, TEMPLATE, context)
