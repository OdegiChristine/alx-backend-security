# IP Tracking: Security and Analytics

This project includes middleware, Celery tasks, and utilities to enhance security and detect suspicious activity:

- **Request Logging**

    Logs every incoming request with IP address, timestamp, path, and geolocation (country, city).

- **IP Blocking**

    Requests from blacklisted IPs are automatically blocked with a 403 Forbidden response.
Includes a management command to block IPs:

```bash
python manage.py block_ip <ip_address>
```

- **Rate Limiting**

    Using django-ratelimit, sensitive views (e.g., login) are protected against brute-force attacks:

    - 5 requests/minute for anonymous users

    - 10 requests/minute for authenticated users

- **Anomaly Detection (Celery Task)**

    A scheduled Celery task runs hourly to flag suspicious IPs:

    - More than 100 requests/hour

    - Accessing sensitive paths (/admin, /login)
Suspicious IPs are stored in the database for review.