"""
URL configuration for secure_payment project.
"""
from django.contrib import admin
from django.urls import path, include
from rest_framework_simplejwt.views import (
    TokenObtainPairView,
    TokenRefreshView,
    TokenVerifyView,
)
from drf_yasg.views import get_schema_view
from drf_yasg import openapi
from rest_framework import permissions

# ── Swagger / OpenAPI schema ──────────────────────────────────────────────────
schema_view = get_schema_view(
    openapi.Info(
        title="Secure Payment API",
        default_version='v1',
        description=(
            "Lab Activity 2 – API Security, Encryption, and Security Best Practices.\n\n"
            "Demonstrates:\n"
            "• **Part A** – Argon2 password hashing\n"
            "• **Part B** – AES-like data encryption via Fernet\n"
            "• **Part C** – Rate limiting (5 requests/minute on login)\n"
            "• **Part D** – Structured security logging\n"
            "• **Part E** – Security testing endpoints"
        ),
        contact=openapi.Contact(email="lab@example.com"),
        license=openapi.License(name="MIT"),
    ),
    public=True,
    permission_classes=[permissions.AllowAny],
)

urlpatterns = [
    # Admin
    path('admin/', admin.site.urls),

    # JWT endpoints
    path('api/auth/login/',   TokenObtainPairView.as_view(),  name='token_obtain_pair'),
    path('api/auth/refresh/', TokenRefreshView.as_view(),     name='token_refresh'),
    path('api/auth/verify/',  TokenVerifyView.as_view(),      name='token_verify'),

    # Payments app
    path('api/', include('payments.urls')),

    # Swagger UI
    path('swagger/', schema_view.with_ui('swagger', cache_timeout=0), name='schema-swagger-ui'),
    path('redoc/',   schema_view.with_ui('redoc',   cache_timeout=0), name='schema-redoc'),
]
