"""
payments/urls.py
"""
from django.urls import path, include
from rest_framework.routers import DefaultRouter
from . import views

router = DefaultRouter()
router.register(r'profiles',     views.PaymentProfileViewSet, basename='profile')
router.register(r'transactions', views.TransactionViewSet,    basename='transaction')
router.register(r'security-logs', views.SecurityLogViewSet,  basename='security-log')

urlpatterns = [
    # Registration
    path('auth/register/', views.RegisterView.as_view(), name='register'),

    # Rate-limited login (Part C)
    path('auth/login-secure/', views.login_view, name='login-secure'),

    # Router endpoints
    path('', include(router.urls)),

    # Part E – Test endpoints
    path('test/no-auth/',        views.test_no_auth,        name='test-no-auth'),
    path('test/rate-limit/',     views.test_rate_limit,     name='test-rate-limit'),
    path('test/invalid-payload/', views.test_invalid_payload, name='test-invalid-payload'),
    path('test/protected/',      views.test_protected,      name='test-protected'),
    path('test/encrypt-demo/',   views.test_encrypt_demo,   name='test-encrypt-demo'),
]
