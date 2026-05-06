"""
payments/admin.py

Register models with the Django admin panel with enhanced display.
"""
from django.contrib import admin
from .models import PaymentProfile, Transaction, SecurityLog


@admin.register(PaymentProfile)
class PaymentProfileAdmin(admin.ModelAdmin):
    list_display  = ['owner', 'masked_card', 'card_holder', 'status', 'created_at']
    list_filter   = ['status']
    search_fields = ['owner__username', 'card_holder']
    readonly_fields = ['masked_card', 'card_number_enc', 'created_at', 'updated_at']

    def masked_card(self, obj):
        return obj.masked_card
    masked_card.short_description = 'Card (masked)'


@admin.register(Transaction)
class TransactionAdmin(admin.ModelAdmin):
    list_display  = ['reference', 'profile', 'amount', 'currency', 'status', 'ip_address', 'created_at']
    list_filter   = ['status', 'currency']
    search_fields = ['reference', 'profile__owner__username']
    readonly_fields = ['created_at', 'ip_address']


@admin.register(SecurityLog)
class SecurityLogAdmin(admin.ModelAdmin):
    list_display  = ['timestamp', 'event_type', 'username', 'ip_address', 'detail']
    list_filter   = ['event_type']
    search_fields = ['username', 'ip_address', 'detail']
    readonly_fields = ['timestamp', 'event_type', 'username', 'ip_address', 'user_agent', 'detail']

    def has_add_permission(self, request):
        return False   # Security logs should never be created manually

    def has_change_permission(self, request, obj=None):
        return False   # Security logs are immutable
