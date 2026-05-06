"""
payments/security_logger.py
Part D – Centralised security logging helper.

All security events (login failures, rate limit hits, decrypt errors, etc.)
are written to both the console and logs/security.log via Python's logging
module configured in settings.py.
"""

import logging
from django.http import HttpRequest
from .models import SecurityLog

# Named logger – routes to 'payments.security' handlers in settings.py
logger = logging.getLogger('payments.security')


def _get_client_ip(request: HttpRequest) -> str:
    """Extract the real client IP, respecting reverse-proxy headers."""
    x_forwarded = request.META.get('HTTP_X_FORWARDED_FOR', '')
    if x_forwarded:
        return x_forwarded.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR', '0.0.0.0')


def _get_user_agent(request: HttpRequest) -> str:
    return request.META.get('HTTP_USER_AGENT', '')


def log_event(
    request: HttpRequest,
    event_type: str,
    username: str = '',
    detail: str = '',
) -> SecurityLog:
    """
    Record a security-relevant event to:
      1. The Python logger  → console + rotating file (logs/security.log)
      2. The SecurityLog DB table for admin audit trail

    Args:
        request:    The Django HTTP request object.
        event_type: One of SecurityLog.EventType choices.
        username:   Username involved in the event (empty = anonymous).
        detail:     Human-readable description of the event.

    Returns:
        The saved SecurityLog instance.
    """
    ip = _get_client_ip(request)
    ua = _get_user_agent(request)

    # ── Python logger ────────────────────────────────────────────────────────
    log_msg = (
        f"[SECURITY] event={event_type} | user={username or 'anonymous'} "
        f"| ip={ip} | detail={detail}"
    )
    if event_type in (
        SecurityLog.EventType.LOGIN_FAILED,
        SecurityLog.EventType.RATE_LIMITED,
        SecurityLog.EventType.DECRYPT_ERROR,
        SecurityLog.EventType.UNAUTHORIZED,
        SecurityLog.EventType.SUSPICIOUS,
    ):
        logger.warning(log_msg)
    else:
        logger.info(log_msg)

    # ── Database record ──────────────────────────────────────────────────────
    entry = SecurityLog.objects.create(
        event_type=event_type,
        username=username,
        ip_address=ip,
        user_agent=ua,
        detail=detail,
    )
    return entry


# ── Convenience wrappers ──────────────────────────────────────────────────────

def log_login_failed(request: HttpRequest, username: str) -> SecurityLog:
    logger.warning(
        "Multiple failed login attempts detected for user '%s' from IP %s.",
        username, _get_client_ip(request),
    )
    return log_event(request, SecurityLog.EventType.LOGIN_FAILED, username,
                     "Failed login attempt.")


def log_login_success(request: HttpRequest, username: str) -> SecurityLog:
    return log_event(request, SecurityLog.EventType.LOGIN_SUCCESS, username,
                     "Successful login.")


def log_rate_limited(request: HttpRequest, username: str = '') -> SecurityLog:
    logger.warning(
        "Rate limit exceeded from IP %s (user=%s).",
        _get_client_ip(request), username or 'anonymous',
    )
    return log_event(request, SecurityLog.EventType.RATE_LIMITED, username,
                     "Rate limit exceeded – request blocked.")


def log_decrypt_error(request: HttpRequest, username: str = '') -> SecurityLog:
    logger.error(
        "Decryption error encountered (user=%s, ip=%s).",
        username or 'anonymous', _get_client_ip(request),
    )
    return log_event(request, SecurityLog.EventType.DECRYPT_ERROR, username,
                     "Invalid or tampered encrypted payload received.")


def log_unauthorized(request: HttpRequest, username: str = '') -> SecurityLog:
    return log_event(request, SecurityLog.EventType.UNAUTHORIZED, username,
                     f"Unauthorized access to {request.path}.")
