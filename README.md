# Secure Payment API

**Lab Activity 2 – API Security, Encryption, and Security Best Practices**  
Module 4: Security Integrated Systems

---

## Overview

A Django REST API that demonstrates all five security concepts from the lab:

| Part | Topic | Implementation |
|------|-------|---------------|
| **A** | Password Hashing | Argon2 via `PASSWORD_HASHERS` |
| **B** | Data Encryption | Fernet (AES-128-CBC + HMAC-SHA256) |
| **C** | Rate Limiting | `django-ratelimit` + DRF throttle |
| **D** | Secure Logging | Python `logging` → rotating file + DB audit trail |
| **E** | Security Testing | 23 automated tests, 5 dedicated test endpoints |

---

## Project Structure

```
API-Security-Encryption-and-Security-Best-Practices/
├── secure_payment/          # Django project settings & URLs
│   ├── settings.py          # All security configs (Argon2, Fernet, logging)
│   └── urls.py              # Root URL conf with JWT + Swagger
├── payments/                # Core application
│   ├── encryption.py        # Part B: Fernet encrypt/decrypt helpers
│   ├── security_logger.py   # Part D: Centralised security event logger
│   ├── models.py            # PaymentProfile, Transaction, SecurityLog
│   ├── serializers.py       # DRF serializers (hashing on register, encrypt on write)
│   ├── views.py             # All views + Part E test endpoints
│   ├── urls.py              # App URL routes
│   ├── admin.py             # Admin with masked card display
│   └── tests.py             # Part E: 23 automated tests
└── logs/
    ├── security.log         # Security events (auto-created)
    └── payments.log         # General app logs (auto-created)
```

---

## Setup

### 1. Install dependencies
```bash
pip install django djangorestframework argon2-cffi cryptography \
            django-ratelimit djangorestframework-simplejwt \
            django-cors-headers drf-yasg
```

### 2. Apply migrations
```bash
python manage.py migrate
```

### 3. Create superuser (for admin panel)
```bash
python manage.py createsuperuser
```

### 4. Run the development server
```bash
python manage.py runserver
```

---

## API Endpoints

### Authentication
| Method | URL | Description |
|--------|-----|-------------|
| `POST` | `/api/auth/register/` | Register (Argon2 password hash) |
| `POST` | `/api/auth/login/` | JWT login (obtain token pair) |
| `POST` | `/api/auth/login-secure/` | Rate-limited login (5/min per IP) |
| `POST` | `/api/auth/refresh/` | Refresh JWT token |

### Payment Resources
| Method | URL | Description |
|--------|-----|-------------|
| `GET/POST` | `/api/profiles/` | List / create payment profiles |
| `GET/PUT/DELETE` | `/api/profiles/{id}/` | Retrieve / update / delete profile |
| `GET/POST` | `/api/transactions/` | List / create transactions |
| `GET` | `/api/security-logs/` | Audit log (admin only) |

### Part E – Test Endpoints
| Method | URL | Scenario |
|--------|-----|---------|
| `GET` | `/api/test/no-auth/` | Test 1: Access without authentication |
| `POST` | `/api/test/rate-limit/` | Test 2: Excessive requests (trigger 429) |
| `POST` | `/api/test/invalid-payload/` | Test 3: Tampered ciphertext → 400 |
| `GET` | `/api/test/protected/` | Test 4: JWT-protected endpoint |
| `GET` | `/api/test/encrypt-demo/` | Test 5: Encryption demonstration |

### Documentation
- **Swagger UI**: http://localhost:8000/swagger/
- **ReDoc**: http://localhost:8000/redoc/
- **Admin Panel**: http://localhost:8000/admin/

---

## Part A – Password Hashing (Argon2)

Configured in `settings.py`:
```python
PASSWORD_HASHERS = [
    'django.contrib.auth.hashers.Argon2PasswordHasher',  # Primary
    'django.contrib.auth.hashers.PBKDF2PasswordHasher',  # Fallback
]
```

Argon2 hashes look like:
```
argon2$argon2id$v=19$m=102400,t=2,p=8$<salt>$<hash>
```

---

## Part B – Data Encryption (Fernet / AES-128-CBC)

Card numbers are **never stored as plaintext**. The `encrypt_field()` / `decrypt_field()` functions in `payments/encryption.py` use Fernet symmetric encryption.

```python
from payments.encryption import encrypt_field, decrypt_field

encrypted = encrypt_field("4111-1111-1111-1111")
# → "gAAAAABp-4Lu..."  (stored in DB)

plaintext = decrypt_field(encrypted)
# → "4111-1111-1111-1111"
```

The API **only returns the masked version**: `**** **** **** 1111`

---

## Part C – Rate Limiting

Two layers of rate limiting:

1. **`@ratelimit` decorator** on `/api/auth/login-secure/`: 5 requests/minute per IP  
2. **DRF `AnonRateThrottle`**: 5 requests/minute for anonymous users  
3. **DRF `UserRateThrottle`**: 30 requests/minute for authenticated users

Exceeding limits returns:
```json
HTTP 429 Too Many Requests
{"detail": "Request was throttled."}
```

---

## Part D – Secure Logging

All security events are logged to:
- **Console** (during development)
- **`logs/security.log`** (rotating, max 5 MB × 5 backups)
- **`SecurityLog` DB table** (queryable via admin)

Logged events:
```
[2026-05-07 01:00:00] [WARNING] [payments.security] [SECURITY] event=login_failed | user=alice | ip=192.168.1.5 | detail=Failed login attempt.
[2026-05-07 01:00:01] [WARNING] [payments.security] [SECURITY] event=rate_limited | user=anonymous | ip=192.168.1.5
[2026-05-07 01:00:02] [ERROR]   [payments.security] [SECURITY] event=decrypt_error | user=anonymous | ip=10.0.0.1
```

---

## Part E – Running the Tests

```bash
python manage.py test payments --verbosity=2
```

**Expected result: 23 tests, 0 failures, 0 errors.**

Test classes:
- `ArgonPasswordHashingTests` — Argon2 hash verification
- `FernetEncryptionTests` — Encrypt/decrypt round-trip + DB storage
- `RateLimitingTests` — 429 on excessive requests
- `SecurityLoggingTests` — SecurityLog DB entries on events
- `SecurityTestEndpointTests` — All 5 Part E scenarios

---

## Security Notes

> **This project is for lab/educational purposes.**  
> For production:
> - Store `SECRET_KEY` and `FERNET_KEY` in environment variables or a secrets manager
> - Use Redis instead of LocMemCache for rate limiting
> - Enable HTTPS (TLS)
> - Set `DEBUG = False`
> - Restrict `ALLOWED_HOSTS`