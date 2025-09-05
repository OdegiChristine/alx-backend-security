from http.client import HTTPResponse

from django.http import HttpResponseForbidden
from django.utils.timezone import now
from .models import RequestLog, BlockedIP
from django.core.cache import cache
from ipgeolocation import geolocator


class RequestLoggingMiddleware:
    # Middleware to log IP address, timestamp, and request path for every incoming request
    # Block requests from blacklisted IPs
    # Cache geolocation lookups for 24 hours

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Get client IP
        ip_address = self.get_client_ip(request)

        # Check if IP is blocked
        if BlockedIP.objects.filter(ip_address=ip_address).exists():
            return HttpResponseForbidden("Your IP address has been blocked.")

        # Get geolocation data
        geo_data = self.get_geolocation(ip_address)

        # Log the request
        RequestLog.objects.create(
            ip_address=ip_address,
            timestamp=now(),
            path=request.path,
            country=geo_data.get("country", ""),
            city=geo_data.get("city", ""),

        )
        return self.get_response(request)

    def get_client_ip(self, request):
        # Extract client IP address from headers or META
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0].strip()
        else:
            ip = request.META.get('REMOTE_ADDR', "")
        return ip

    def get_geolocation(self, ip_address):
        """
        Retrieve geolocation info for an IP, caching results for 24 hours.
        """
        cache_key = f"geo_{ip_address}"
        geo_data = cache.get(cache_key)

        if geo_data is None:
            try:
                location = geolocator(ip_address)
                geo_data = {
                    "country": location.get("country_name", "")
                    "city": location.get("city", ""),
                }
            except Exception:
                geo_data = {"country": "", "city": ""}

            # Cache for 24 hours
            cache.set(cache_key, geo_data, timeout=60 * 60 * 24)

        return geo_data
