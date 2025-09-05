from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from ratelimit.decorators import ratelimit
from django.conf import settings
from .utils import user_or_ip

@csrf_exempt
@ratelimit(
    key=user_or_ip,
    rate=settings.RATE_LIMIT_ANONYMOUS,
    method="POST",
    block=True,
)
@ratelimit(
    key=user_or_ip,
    rate=settings.RATE_LIMIT_AUTHENTICATED,
    method="POST",
    block=True,
)
def login_view(request):
    if request.method == "POST":
        return JsonResponse({"status": "ok", "message": "Login successful"})
    return JsonResponse({"error": "Only POST allowed"}, status=405)
