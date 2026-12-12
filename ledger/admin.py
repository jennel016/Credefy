from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from .models import LedgerBlock, NodeRegistry, SyncLog, User, VerificationLog


@admin.register(User)
class CredefyUserAdmin(UserAdmin):
    fieldsets = UserAdmin.fieldsets + (('Credefy', {'fields': ('role',)}),)
    list_display = ('username', 'first_name', 'last_name', 'role', 'is_active')


admin.site.register(NodeRegistry)
admin.site.register(LedgerBlock)
admin.site.register(VerificationLog)
admin.site.register(SyncLog)
