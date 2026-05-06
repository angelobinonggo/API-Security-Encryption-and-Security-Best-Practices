"""
payments/models.py

Models:
  - PaymentProfile  : stores user payment info with Fernet-encrypted card number
  - SecurityLog     : audit trail for security-relevant events
"""

import logging
from django.db import models
from django.contrib.auth.models import User
from .encryption import encrypt_field, decrypt_field, mask_card_number

logger = logging.getLogger('payments.security')


# ──────────────────────────────────────────────────────────────────────────────
# Payment Profile
# ──────────────────────────────────────────────────────────────────────────────
class PaymentProfile(models.Model):
    """
    Stores sensitive payment information for a user.

    The card_number field is ALWAYS stored encrypted (Fernet / AES-128-CBC).
    Plain-text card numbers are NEVER persisted to the database.
    """

    class Status(models.TextChoices):
        ACTIVE   = 'active',   'Active'
        INACTIVE = 'inactive', 'Inactive'
        BLOCKED  = 'blocked',  'Blocked'

    owner           = models.OneToOneField(User, on_delete=models.CASCADE, related_name='payment_profile')
    # encrypted Fernet token stored here – never the raw PAN
    card_number_enc = models.TextField(help_text="Fernet-encrypted card number (PAN)")
    card_holder     = models.CharField(max_length=120)
    expiry_month    = models.PositiveSmallIntegerField()          # 1–12
    expiry_year     = models.PositiveSmallIntegerField()          # e.g. 2028
    status          = models.CharField(max_length=10, choices=Status.choices, default=Status.ACTIVE)
    created_at      = models.DateTimeField(auto_now_add=True)
    updated_at      = models.DateTimeField(auto_now=True)

    # ── Encryption helpers ───────────────────────────────────────────────────

    def set_card_number(self, raw_card: str) -> None:
        """Encrypt and store the card number. Never call save() inside here."""
        logger.info(
            "Setting card number for user '%s' – storing as %s",
            self.owner.username,
            mask_card_number(raw_card),
        )
        self.card_number_enc = encrypt_field(raw_card)

    def get_card_number(self) -> str:
        """Decrypt and return the raw card number. Use with care."""
        return decrypt_field(self.card_number_enc)

    @property
    def masked_card(self) -> str:
        """Safe display value – never exposes the real PAN."""
        try:
            raw = self.get_card_number()
            return mask_card_number(raw)
        except ValueError:
            return '**** **** **** ????'

    class Meta:
        verbose_name = 'Payment Profile'
        verbose_name_plural = 'Payment Profiles'
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f"PaymentProfile({self.owner.username} | {self.masked_card})"


# ──────────────────────────────────────────────────────────────────────────────
# Transaction
# ──────────────────────────────────────────────────────────────────────────────
class Transaction(models.Model):
    """Records a payment transaction against a PaymentProfile."""

    class TxStatus(models.TextChoices):
        PENDING   = 'pending',   'Pending'
        SUCCESS   = 'success',   'Success'
        FAILED    = 'failed',    'Failed'
        REFUNDED  = 'refunded',  'Refunded'

    profile     = models.ForeignKey(PaymentProfile, on_delete=models.CASCADE, related_name='transactions')
    amount      = models.DecimalField(max_digits=12, decimal_places=2)
    currency    = models.CharField(max_length=3, default='USD')
    description = models.CharField(max_length=255, blank=True)
    status      = models.CharField(max_length=10, choices=TxStatus.choices, default=TxStatus.PENDING)
    reference   = models.CharField(max_length=64, unique=True)
    ip_address  = models.GenericIPAddressField(null=True, blank=True)
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = 'Transaction'
        verbose_name_plural = 'Transactions'
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f"Transaction({self.reference} | {self.amount} {self.currency} | {self.status})"


# ──────────────────────────────────────────────────────────────────────────────
# Security Log  (Part D)
# ──────────────────────────────────────────────────────────────────────────────
class SecurityLog(models.Model):
    """
    Audit trail for security-relevant events:
      - Failed login attempts
      - Rate limit violations
      - Decryption errors
      - Suspicious access patterns
    """

    class EventType(models.TextChoices):
        LOGIN_FAILED     = 'login_failed',     'Login Failed'
        LOGIN_SUCCESS    = 'login_success',    'Login Success'
        RATE_LIMITED     = 'rate_limited',     'Rate Limited'
        DECRYPT_ERROR    = 'decrypt_error',    'Decryption Error'
        UNAUTHORIZED     = 'unauthorized',     'Unauthorized Access'
        PAYMENT_CREATED  = 'payment_created',  'Payment Created'
        SUSPICIOUS       = 'suspicious',       'Suspicious Activity'

    event_type  = models.CharField(max_length=30, choices=EventType.choices)
    username    = models.CharField(max_length=150, blank=True)
    ip_address  = models.GenericIPAddressField(null=True, blank=True)
    user_agent  = models.TextField(blank=True)
    detail      = models.TextField(blank=True)
    timestamp   = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = 'Security Log'
        verbose_name_plural = 'Security Logs'
        ordering = ['-timestamp']

    def __str__(self) -> str:
        return f"[{self.timestamp:%Y-%m-%d %H:%M:%S}] {self.event_type} – {self.username or 'anonymous'}"
