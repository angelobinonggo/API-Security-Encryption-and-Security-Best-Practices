"""
payments/views.py

Parts A–E of Lab Activity 2 all demonstrated here:

  Part A – Password hashing: RegisterView uses Argon2 via Django's set_password()
  Part B – Encryption: PaymentProfileViewSet encrypts/decrypts card numbers
  Part C – Rate limiting: @ratelimit on login + DRF throttle on all endpoints
  Part D – Logging: security_logger records every security event
  Part E – Test endpoints: /api/test/* for the five required scenarios
"""

import logging
import uuid
from django.contrib.auth import authenticate
from django.contrib.auth.models import User
from django.views.decorators.http import require_http_methods
from django.http import JsonResponse
from rest_framework import generics, viewsets, status, permissions
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.response import Response
from rest_framework.throttling import AnonRateThrottle, UserRateThrottle
from rest_framework_simplejwt.tokens import RefreshToken
from django_ratelimit.decorators import ratelimit   # Part C
from drf_yasg.utils import swagger_auto_schema
from drf_yasg import openapi

from .models import PaymentProfile, Transaction, SecurityLog
from .serializers import (
    RegisterSerializer,
    PaymentProfileSerializer,
    TransactionSerializer,
    SecurityLogSerializer,
)
from .security_logger import (
    log_login_failed,
    log_login_success,
    log_rate_limited,
    log_decrypt_error,
    log_unauthorized,
    log_event,
)
from .encryption import decrypt_field

logger = logging.getLogger('payments')


# ──────────────────────────────────────────────────────────────────────────────
# Part A – User Registration (Argon2 password hashing)
# ──────────────────────────────────────────────────────────────────────────────
class RegisterView(generics.CreateAPIView):
    """
    POST /api/auth/register/

    Register a new user. Password is hashed with **Argon2** (the most
    memory-hard and brute-force resistant algorithm) via Django's
    PASSWORD_HASHERS setting before being stored.

    Part A: Argon2 password hashing.
    """
    queryset           = User.objects.all()
    serializer_class   = RegisterSerializer
    permission_classes = [permissions.AllowAny]

    @swagger_auto_schema(
        operation_summary="Register a new user (Argon2 hashed password)",
        operation_description=(
            "**Part A – Password Hashing**\n\n"
            "Creates a new user. The password is hashed using **Argon2** "
            "(configured in `PASSWORD_HASHERS`), which is the most secure "
            "password hashing algorithm recommended by OWASP."
        ),
        responses={201: RegisterSerializer},
    )
    def post(self, request, *args, **kwargs):
        response = super().post(request, *args, **kwargs)
        if response.status_code == 201:
            logger.info("User registered: %s", request.data.get('username'))
        return response


# ──────────────────────────────────────────────────────────────────────────────
# Part C – Login with rate limiting (5 requests/minute per IP)
# ──────────────────────────────────────────────────────────────────────────────
@ratelimit(key='ip', rate='5/m', block=True)      # Part C: rate limit login
def login_view(request):
    """
    POST /api/auth/login-secure/

    Rate-limited login endpoint (max 5 attempts/minute per IP).
    Returns JWT access + refresh tokens on success.

    Part C: Rate Limiting.
    Part D: Security logging.
    """
    if request.method != 'POST':
        return JsonResponse({'error': 'Method not allowed.'}, status=405)

    import json
    try:
        data     = json.loads(request.body)
        username = data.get('username', '')
        password = data.get('password', '')
    except (json.JSONDecodeError, AttributeError):
        return JsonResponse({'error': 'Invalid JSON body.'}, status=400)

    was_limited = getattr(request, 'limited', False)
    if was_limited:
        log_rate_limited(request, username)
        return JsonResponse(
            {'error': 'Too many login attempts. Please wait before retrying.'},
            status=429,
        )

    user = authenticate(request, username=username, password=password)

    if user is None:
        # Part D: log failed attempt
        log_login_failed(request, username)
        return JsonResponse({'error': 'Invalid credentials.'}, status=401)

    # Part D: log success
    log_login_success(request, username)

    # Issue JWT tokens
    refresh = RefreshToken.for_user(user)
    return JsonResponse({
        'access':  str(refresh.access_token),
        'refresh': str(refresh),
        'username': user.username,
    })


# ──────────────────────────────────────────────────────────────────────────────
# Part B – Payment Profile (Fernet-encrypted card numbers)
# ──────────────────────────────────────────────────────────────────────────────
class PaymentProfileViewSet(viewsets.ModelViewSet):
    """
    CRUD for PaymentProfile.

    Card numbers are **encrypted with Fernet (AES-128-CBC + HMAC-SHA256)**
    before being stored in the database.  The API never returns the raw PAN –
    only the masked version (e.g. `**** **** **** 1111`).

    Part B: Data Encryption.
    """
    serializer_class   = PaymentProfileSerializer
    permission_classes = [permissions.IsAuthenticated]
    throttle_classes   = [UserRateThrottle]

    def get_queryset(self):
        # Users can only access their own profile
        return PaymentProfile.objects.filter(owner=self.request.user)

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)
        log_event(
            self.request,
            SecurityLog.EventType.PAYMENT_CREATED,
            username=self.request.user.username,
            detail="PaymentProfile created.",
        )


# ──────────────────────────────────────────────────────────────────────────────
# Transaction ViewSet
# ──────────────────────────────────────────────────────────────────────────────
class TransactionViewSet(viewsets.ModelViewSet):
    """CRUD for Transactions (authenticated users only see their own)."""
    serializer_class   = TransactionSerializer
    permission_classes = [permissions.IsAuthenticated]
    throttle_classes   = [UserRateThrottle]

    def get_queryset(self):
        return Transaction.objects.filter(profile__owner=self.request.user)

    def perform_create(self, serializer):
        profile = PaymentProfile.objects.get(owner=self.request.user)
        ip      = self.request.META.get('REMOTE_ADDR')
        ref     = uuid.uuid4().hex[:16].upper()
        serializer.save(profile=profile, ip_address=ip, reference=ref)


# ──────────────────────────────────────────────────────────────────────────────
# Security Log (admin read-only)
# ──────────────────────────────────────────────────────────────────────────────
class SecurityLogViewSet(viewsets.ReadOnlyModelViewSet):
    """
    Read-only view of all security events.
    Restricted to admin users only.

    Part D: Logging.
    """
    queryset           = SecurityLog.objects.all()
    serializer_class   = SecurityLogSerializer
    permission_classes = [permissions.IsAdminUser]


# ──────────────────────────────────────────────────────────────────────────────
# Part E – Security Test Endpoints
# ──────────────────────────────────────────────────────────────────────────────

@api_view(['GET'])
@permission_classes([permissions.AllowAny])
def test_no_auth(request):
    """
    GET /api/test/no-auth/

    **Part E – Test 1: Access without authentication.**
    Returns 401 for non-authenticated access to a protected resource.
    """
    if not request.user.is_authenticated:
        log_unauthorized(request)
        return Response(
            {
                'test': 'no_auth',
                'result': 'FAIL – No authentication token provided.',
                'hint': 'Include Authorization: Bearer <token> header.',
            },
            status=status.HTTP_401_UNAUTHORIZED,
        )
    return Response(
        {'test': 'no_auth', 'result': 'PASS – Authenticated as ' + request.user.username},
        status=status.HTTP_200_OK,
    )


@api_view(['POST'])
@permission_classes([permissions.AllowAny])
@throttle_classes([AnonRateThrottle])
def test_rate_limit(request):
    """
    POST /api/test/rate-limit/

    **Part E – Test 2: Excessive API requests.**
    Hit this endpoint more than 5 times per minute to trigger a 429.
    """
    return Response(
        {
            'test': 'rate_limit',
            'result': 'Request accepted.',
            'hint': 'Send >5 requests/minute to this endpoint to get a 429 response.',
        },
        status=status.HTTP_200_OK,
    )


@api_view(['POST'])
@permission_classes([permissions.AllowAny])
def test_invalid_payload(request):
    """
    POST /api/test/invalid-payload/

    **Part E – Test 3: Invalid encrypted payload.**
    Body: { "ciphertext": "<any string>" }
    Returns 400 with a security log entry if the token is invalid/tampered.
    """
    ciphertext = request.data.get('ciphertext', '')
    if not ciphertext:
        return Response(
            {'test': 'invalid_payload', 'error': 'Provide "ciphertext" field.'},
            status=status.HTTP_400_BAD_REQUEST,
        )
    try:
        plaintext = decrypt_field(ciphertext)
        return Response(
            {'test': 'invalid_payload', 'result': 'PASS – Decrypted OK.', 'plaintext': plaintext},
            status=status.HTTP_200_OK,
        )
    except ValueError as exc:
        log_decrypt_error(
            request,
            username=request.user.username if request.user.is_authenticated else 'anonymous',
        )
        return Response(
            {
                'test': 'invalid_payload',
                'result': 'FAIL – Invalid or tampered ciphertext.',
                'error': str(exc),
            },
            status=status.HTTP_400_BAD_REQUEST,
        )


@api_view(['GET'])
@permission_classes([permissions.IsAuthenticated])
def test_protected(request):
    """
    GET /api/test/protected/

    **Part E – Test 4: Authenticated access to protected resource.**
    Requires valid JWT Bearer token.
    """
    return Response(
        {
            'test': 'protected',
            'result': 'PASS',
            'authenticated_user': request.user.username,
            'user_id': request.user.id,
        },
        status=status.HTTP_200_OK,
    )


@api_view(['GET'])
@permission_classes([permissions.IsAuthenticated])
def test_encrypt_demo(request):
    """
    GET /api/test/encrypt-demo/

    **Part E – Test 5: Encryption demo.**
    Demonstrates encrypting a sample card number and returning the
    ciphertext + masked version (plaintext is NEVER returned in production).
    """
    from .encryption import encrypt_field, mask_card_number
    sample = '4111-1111-1111-1111'
    encrypted = encrypt_field(sample)
    return Response(
        {
            'test': 'encrypt_demo',
            'sample_card': sample,
            'encrypted_token': encrypted,
            'masked': mask_card_number(sample),
            'note': (
                'In production the raw card number is NEVER returned. '
                'Only the masked version is exposed via the API.'
            ),
        },
        status=status.HTTP_200_OK,
    )
