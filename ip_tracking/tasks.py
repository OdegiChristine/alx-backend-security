from celery import shared_task
from django.utils import timezone
from django.db.models import Count
from datetime import timedelta

from .models import RequestLog, SuspiciousIP


SENSITIVE_PATHS = ["/admin", "/login"]


@shared_task
def detect_suspicious_ips():
    """
    Hourly task to detect suspicious IPs:
        - More than 100 requests in the past hour
        - Accessing sensitive paths (/admin, /login)
    """
    one_hour_ago = timezone.now() - timedelta(hours=1)

    # 1. Detect high request volume
    high_volume_ips = (
        RequestLog.objects.filter(timestamp__gte=one_hour_ago)
        .values("ip_address")
        .annotate(req_count=Count("id"))
        .filter(req_count__gt=100)
    )

    for entry in high_volume_ips:
        ip = entry["ip_address"]
        SuspiciousIP.objects.get_or_create(
            ip_address=ip, reason="High request volume (>100 in 1h)"
        )

    # 2. Detect sensitive path access
    sensitive_logs = RequestLog.objects.filter(
        timestamp__gte=one_hour_ago, path__in=SENSITIVE_PATHS
    ).values_list("ip_address", flat=True)

    for ip in set(sensitive_logs):
        SuspiciousIP.objects.get_or_create(
            ip_address=ip, reason="Accessed sensitive path (/admin or /login"
        )
