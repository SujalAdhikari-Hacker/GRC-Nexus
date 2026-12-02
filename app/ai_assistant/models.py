"""Database models for persistent, per-user tenant-isolated AI Co-Pilot chat."""
from django.conf import settings
from django.db import models


class AIChatMessage(models.Model):
    """Stores one turn of an AI Co-Pilot conversation for one user and tenant.

    Every query filters strictly by ``user`` and ``organization`` (and PostgreSQL
    RLS locks ``user_id = app.user_id``), so refreshing the browser or switching
    pages preserves conversation state without ever sharing history across
    accounts or client organizations.
    """

    ROLE_USER = 'user'
    ROLE_ASSISTANT = 'assistant'
    ROLE_CHOICES = [
        (ROLE_USER, 'User'),
        (ROLE_ASSISTANT, 'Assistant'),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='ai_chat_messages',
    )
    organization = models.ForeignKey(
        'core.Organization',
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name='ai_chat_messages',
    )
    role = models.CharField(max_length=16, choices=ROLE_CHOICES)
    content = models.TextField()
    intent = models.CharField(max_length=40, blank=True, default='')
    payload = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['created_at', 'pk']
        indexes = [
            models.Index(
                fields=['user', 'organization', 'created_at'],
                name='ai_chat_user_org_dt_idx',
            ),
        ]

    def __str__(self):
        org_label = self.organization.name if self.organization_id else 'Global'
        return f'{self.user.username} ({org_label}) [{self.role}]: {self.content[:40]}'
