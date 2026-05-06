"""
payments/serializers.py

Serializers for:
  - User registration (with Argon2 password hashing via Django's make_password)
  - PaymentProfile (card number encrypted on write, masked on read)
  - Transaction
  - SecurityLog
"""

import uuid
import logging
from django.contrib.auth.models import User
from django.contrib.auth.hashers import make_password
from rest_framework import serializers
from .models import PaymentProfile, Transaction, SecurityLog

logger = logging.getLogger('payments.security')


# ──────────────────────────────────────────────────────────────────────────────
# Part A – User Registration (Argon2 hashing via Django AUTH)
# ──────────────────────────────────────────────────────────────────────────────
class RegisterSerializer(serializers.ModelSerializer):
    """
    Registers a new user.
    Django automatically uses the first entry in PASSWORD_HASHERS (Argon2)
    when set_password() is called.
    """
    password  = serializers.CharField(write_only=True, min_length=8,
                                       style={'input_type': 'password'})
    password2 = serializers.CharField(write_only=True, min_length=8,
                                       style={'input_type': 'password'},
                                       label='Confirm password')

    class Meta:
        model  = User
        fields = ['id', 'username', 'email', 'password', 'password2']
        read_only_fields = ['id']

    def validate(self, attrs):
        if attrs['password'] != attrs['password2']:
            raise serializers.ValidationError({"password": "Passwords do not match."})
        return attrs

    def create(self, validated_data):
        validated_data.pop('password2')
        raw_password = validated_data.pop('password')

        user = User(**validated_data)
        # set_password() hashes using the first PASSWORD_HASHER → Argon2
        user.set_password(raw_password)
        user.save()

        logger.info("New user registered: '%s' (id=%d).", user.username, user.pk)
        return user


# ──────────────────────────────────────────────────────────────────────────────
# Part B – Payment Profile (Fernet encryption)
# ──────────────────────────────────────────────────────────────────────────────
class PaymentProfileSerializer(serializers.ModelSerializer):
    """
    - Write : accepts plain 'card_number' → encrypts before save.
    - Read  : returns 'masked_card' only; raw PAN is never exposed via API.
    """
    card_number = serializers.CharField(
        write_only=True,
        max_length=19,
        help_text="Raw card number (e.g. 4111-1111-1111-1111). Stored encrypted.",
    )
    masked_card = serializers.SerializerMethodField(read_only=True)
    owner       = serializers.ReadOnlyField(source='owner.username')

    class Meta:
        model  = PaymentProfile
        fields = [
            'id', 'owner', 'card_number', 'masked_card',
            'card_holder', 'expiry_month', 'expiry_year',
            'status', 'created_at', 'updated_at',
        ]
        read_only_fields = ['id', 'owner', 'masked_card', 'created_at', 'updated_at']

    def get_masked_card(self, obj) -> str:
        return obj.masked_card

    def create(self, validated_data):
        raw_card = validated_data.pop('card_number')
        profile  = PaymentProfile(**validated_data)
        profile.set_card_number(raw_card)   # Part B: encrypt
        profile.save()
        logger.info("PaymentProfile created for user '%s'.", profile.owner.username)
        return profile

    def update(self, instance, validated_data):
        raw_card = validated_data.pop('card_number', None)
        if raw_card:
            instance.set_card_number(raw_card)
        for attr, value in validated_data.items():
            setattr(instance, attr, value)
        instance.save()
        return instance


# ──────────────────────────────────────────────────────────────────────────────
# Transaction
# ──────────────────────────────────────────────────────────────────────────────
class TransactionSerializer(serializers.ModelSerializer):
    masked_card = serializers.SerializerMethodField(read_only=True)

    class Meta:
        model  = Transaction
        fields = [
            'id', 'profile', 'masked_card', 'amount', 'currency',
            'description', 'status', 'reference', 'ip_address', 'created_at',
        ]
        read_only_fields = ['id', 'reference', 'ip_address', 'created_at', 'masked_card']

    def get_masked_card(self, obj) -> str:
        return obj.profile.masked_card

    def create(self, validated_data):
        # Auto-generate a unique reference if not provided
        validated_data.setdefault('reference', uuid.uuid4().hex[:16].upper())
        return super().create(validated_data)


# ──────────────────────────────────────────────────────────────────────────────
# Security Log (read-only)
# ──────────────────────────────────────────────────────────────────────────────
class SecurityLogSerializer(serializers.ModelSerializer):
    class Meta:
        model  = SecurityLog
        fields = '__all__'
        read_only_fields = (
            'id', 'event_type', 'username', 'ip_address',
            'user_agent', 'detail', 'timestamp',
        )
