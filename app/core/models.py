import secrets

from django.conf import settings
from django.contrib.auth.models import AbstractUser
from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.utils.text import slugify
from simple_history.models import HistoricalRecords


class Organization(models.Model):
    """Client organization (tenant) managed in the multi-tenant GRC platform."""

    STATUS_CHOICES = [
        ('active',     'Active'),
        ('onboarding', 'Onboarding'),
        ('suspended',  'Suspended'),
        ('archived',   'Archived'),
    ]

    name = models.CharField(max_length=200, unique=True)
    slug = models.SlugField(max_length=120, unique=True, blank=True)
    industry = models.CharField(max_length=120, blank=True, default='Technology & SaaS')
    status = models.CharField(
        max_length=20, choices=STATUS_CHOICES, default='active', db_index=True
    )
    created_by_auditor = models.ForeignKey(
        'core.User', null=True, blank=True,
        on_delete=models.SET_NULL,
        related_name='created_organizations',
        db_column='created_by_auditor_id',
    )
    contact_email = models.EmailField(blank=True)
    notes = models.TextField(blank=True)
    assigned_frameworks = models.ManyToManyField(
        'frameworks.Framework', blank=True, related_name='organizations'
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    history = HistoricalRecords()

    class Meta:
        db_table = 'organizations'
        ordering = ['name']
        verbose_name = 'Client organization'
        verbose_name_plural = 'Client organizations'

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        if not self.slug:
            base = slugify(self.name)[:100] or 'organization'
            candidate = base
            idx = 2
            while Organization.objects.exclude(pk=self.pk).filter(slug=candidate).exists():
                candidate = f'{base}-{idx}'[:120]
                idx += 1
            self.slug = candidate
        super().save(*args, **kwargs)

    def get_default_department(self):
        """Return or create the primary department for this client organization."""
        dept = self.departments.order_by('id').first()
        if dept is None:
            dept, _ = Department.objects.get_or_create(
                organization=self,
                name='General Compliance',
            )
        return dept


class Department(models.Model):
    organization = models.ForeignKey(
        Organization, null=True, blank=True,
        on_delete=models.CASCADE, related_name='departments',
    )
    name = models.CharField(max_length=200)
    parent = models.ForeignKey(
        'self', null=True, blank=True,
        on_delete=models.SET_NULL, related_name='children'
    )
    has_org_read_oversight = models.BooleanField(
        default=False,
        help_text=(
            'Members of this department have read-only visibility across all '
            'departments (e.g. Internal Audit, Compliance).'
        ),
    )
    created_at = models.DateTimeField(auto_now_add=True)

    history = HistoricalRecords()

    class Meta:
        ordering = ['name']
        constraints = [
            models.UniqueConstraint(
                fields=['organization', 'name'],
                name='unique_dept_name_per_org',
            ),
        ]

    def __str__(self):
        return self.name


class User(AbstractUser):
    ROLE_SUPERADMIN = 'SUPERADMIN'
    ROLE_LEAD_AUDITOR = 'LEAD_AUDITOR'
    ROLE_AUDIT_ASSISTANT = 'AUDIT_ASSISTANT'
    ROLE_ORG_ADMIN = 'ORG_ADMIN'
    ROLE_COMPLIANCE_OFFICER = 'COMPLIANCE_OFFICER'

    ROLE_CHOICES = [
        (ROLE_SUPERADMIN,         'Superadmin'),
        (ROLE_LEAD_AUDITOR,       'Lead Auditor'),
        (ROLE_AUDIT_ASSISTANT,    'Audit Assistant'),
        (ROLE_ORG_ADMIN,          'Organization Admin'),
        (ROLE_COMPLIANCE_OFFICER, 'Compliance Officer'),
    ]

    ACCOUNT_STATUS_CHOICES = [
        ('active',    'Active'),
        ('pending',   'Pending Approval'),
        ('suspended', 'Suspended'),
    ]

    role = models.CharField(
        max_length=30, choices=ROLE_CHOICES,
        default=ROLE_COMPLIANCE_OFFICER, db_index=True,
    )
    account_status = models.CharField(
        max_length=20, choices=ACCOUNT_STATUS_CHOICES,
        default='active', db_index=True,
    )
    department = models.ForeignKey(
        Department, null=True, blank=True,
        on_delete=models.SET_NULL, related_name='users'
    )
    is_hod = models.BooleanField(default=False)
    # Seeded/default-password accounts must rotate before using the app.
    must_change_password = models.BooleanField(default=False)
    session_nonce = models.CharField(
        max_length=32,
        default='',
        blank=True,
        editable=False,
        help_text='Rotated to immediately invalidate all active sessions for this user.',
    )

    history = HistoricalRecords()

    def __str__(self):
        return self.username

    def save(self, *args, **kwargs):
        if self.is_superuser:
            self.role = self.ROLE_SUPERADMIN
            self.account_status = 'active'
            self.is_staff = True
        elif self.role == self.ROLE_SUPERADMIN:
            self.is_superuser = True
            self.is_staff = True
        elif self.role == self.ROLE_ORG_ADMIN:
            self.is_hod = True
            self.is_superuser = False
            self.is_staff = False
        if self.account_status in ('pending', 'suspended'):
            self.is_active = False
        super().save(*args, **kwargs)

    @property
    def is_superadmin(self) -> bool:
        return bool(self.is_superuser or self.role == self.ROLE_SUPERADMIN)

    @property
    def is_lead_auditor(self) -> bool:
        return bool(not self.is_superadmin and self.role == self.ROLE_LEAD_AUDITOR)

    @property
    def is_audit_assistant(self) -> bool:
        return bool(not self.is_superadmin and self.role == self.ROLE_AUDIT_ASSISTANT)

    @property
    def is_org_admin(self) -> bool:
        return bool(not self.is_superadmin and self.role == self.ROLE_ORG_ADMIN)

    @property
    def is_compliance_officer(self) -> bool:
        return bool(not self.is_superadmin and self.role == self.ROLE_COMPLIANCE_OFFICER)

    @property
    def can_admin_organization(self) -> bool:
        return bool(self.is_org_admin)

    @property
    def is_auditor(self) -> bool:
        return bool(self.is_lead_auditor or self.is_audit_assistant)

    @property
    def can_switch_organizations(self) -> bool:
        return bool(self.is_lead_auditor or self.is_audit_assistant)

    @property
    def can_final_approve(self) -> bool:
        return bool(self.is_lead_auditor)

    @property
    def role_label(self) -> str:
        if self.is_superadmin:
            return 'Superadmin'
        return dict(self.ROLE_CHOICES).get(self.role, 'Compliance Officer')

    def get_session_auth_hash(self):
        if not self.session_nonce:
            return super().get_session_auth_hash()
        return salted_hmac(
            'core.models.User.get_session_auth_hash',
            f'{self.password}:{self.session_nonce}',
            secret=settings.SECRET_KEY,
            algorithm='sha256',
        ).hexdigest()

    def revoke_sessions(self):
        """Invalidate every active session for this user across all devices."""
        self.session_nonce = secrets.token_hex(16)
        self.save(update_fields=['session_nonce'])
        try:
            from django.contrib.sessions.models import Session

            user_id_str = str(self.pk)
            pks_to_delete = []
            for sess in Session.objects.all().iterator():
                try:
                    data = sess.get_decoded()
                except Exception:
                    continue
                if str(data.get('_auth_user_id', '')) == user_id_str:
                    pks_to_delete.append(sess.pk)
            if pks_to_delete:
                Session.objects.filter(pk__in=pks_to_delete).delete()
        except Exception:
            # Non-DB session engines still drop sessions immediately because
            # session_nonce invalidates get_session_auth_hash().
            pass


def real_users(queryset=None):
    """Return real application users, excluding django-guardian's AnonymousUser."""
    from django.conf import settings
    anon_name = getattr(settings, 'ANONYMOUS_USER_NAME', 'AnonymousUser')
    qs = queryset if queryset is not None else User.objects.all()
    if anon_name:
        qs = qs.exclude(username=anon_name)
    return qs


class OrganizationMember(models.Model):
    """Maps users to client organizations with their role inside that org.

    ``LEAD_AUDITOR`` and ``AUDIT_ASSISTANT`` may belong to multiple client
    organizations. ``COMPLIANCE_OFFICER`` is strictly locked to a single
    organization at both model validation and save time.
    """

    ROLE_IN_ORG_CHOICES = [
        (User.ROLE_LEAD_AUDITOR,       'Lead Auditor'),
        (User.ROLE_AUDIT_ASSISTANT,    'Audit Assistant'),
        (User.ROLE_ORG_ADMIN,          'Organization Admin'),
        (User.ROLE_COMPLIANCE_OFFICER, 'Compliance Officer'),
    ]

    user = models.ForeignKey(
        'core.User', on_delete=models.CASCADE, related_name='organization_memberships'
    )
    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name='memberships'
    )
    role_in_org = models.CharField(
        max_length=30,
        choices=ROLE_IN_ORG_CHOICES,
        default=User.ROLE_COMPLIANCE_OFFICER,
    )
    invited_by = models.ForeignKey(
        'core.User', null=True, blank=True,
        on_delete=models.SET_NULL, related_name='sent_org_invitations',
    )
    created_at = models.DateTimeField(auto_now_add=True)

    history = HistoricalRecords()

    class Meta:
        db_table = 'organization_members'
        ordering = ['organization__name', 'user__username']
        verbose_name = 'Organization member'
        verbose_name_plural = 'Organization members'
        constraints = [
            models.UniqueConstraint(
                fields=['user', 'organization'],
                name='unique_user_per_organization',
            ),
        ]

    def __str__(self):
        return f'{self.user.username} @ {self.organization.name} ({self.get_role_in_org_display()})'

    def clean(self):
        super().clean()
        if not self.user_id:
            return
        user_role = getattr(self.user, 'role', '')
        locked_roles = (User.ROLE_COMPLIANCE_OFFICER, User.ROLE_ORG_ADMIN)
        is_locked = user_role in locked_roles or self.role_in_org in locked_roles
        if is_locked and not getattr(self.user, 'is_superadmin', False):
            qs = OrganizationMember.objects.filter(user_id=self.user_id).exclude(
                organization_id=self.organization_id
            )
            if self.pk:
                qs = qs.exclude(pk=self.pk)
            if qs.exists():
                raise ValidationError(
                    'A single-organization member (Organization Admin or Compliance Officer) '
                    'can only belong to one organization.'
                )

    def save(self, *args, **kwargs):
        self.full_clean()
        super().save(*args, **kwargs)


class UserMFA(models.Model):
    """Per-user TOTP second factor and hashed one-time backup codes."""

    user = models.OneToOneField(
        User, on_delete=models.CASCADE, related_name='mfa'
    )
    secret = models.CharField(max_length=64)
    enabled = models.BooleanField(default=False)
    backup_codes = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    confirmed_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f'MFA for {self.user.username} ({"on" if self.enabled else "off"})'


class OrganisationProfile(models.Model):
    """
    Organization-level facts that don't come from other data — used to build
    the Business Position summary in the executive report for a client org
    (or platform fallback pk=1).
    """
    organization = models.OneToOneField(
        Organization, null=True, blank=True,
        on_delete=models.CASCADE, related_name='profile',
    )
    executive_sponsor = models.ForeignKey(
        'core.User', null=True, blank=True,
        on_delete=models.SET_NULL,
        related_name='sponsored_org',
        help_text='Executive-level sponsor for security (e.g. CFO, COO)'
    )
    security_committee_chair = models.ForeignKey(
        'core.User', null=True, blank=True,
        on_delete=models.SET_NULL,
        related_name='chaired_committee',
        help_text='Chair of the security steering committee'
    )
    last_board_report_date = models.DateField(
        null=True, blank=True,
        help_text='Date of the most recent board security briefing'
    )
    board_report_enabled = models.BooleanField(
        default=True,
        help_text='Enable scheduled monthly executive PDF board-report delivery.',
    )
    board_report_recipients = models.TextField(
        blank=True,
        help_text='Additional recipient emails (comma or newline separated) for the monthly board pack.',
    )
    last_board_report_sent_at = models.DateTimeField(
        null=True, blank=True, editable=False,
        help_text='Timestamp when the automated board-report pack was last emailed.',
    )

    annual_revenue = models.DecimalField(
        max_digits=16, decimal_places=2, default=0,
        help_text='Total annual revenue'
    )
    annual_security_budget = models.DecimalField(
        max_digits=14, decimal_places=2, default=0,
        help_text='Total annual security budget'
    )

    total_employees = models.PositiveIntegerField(default=0)
    security_headcount = models.PositiveIntegerField(default=0)
    grc_headcount = models.PositiveIntegerField(default=0)

    posture_statement = models.TextField(blank=True)

    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        'core.User', null=True, blank=True,
        on_delete=models.SET_NULL,
        related_name='updated_org_profile'
    )

    history = HistoricalRecords()

    class Meta:
        verbose_name = 'Organisation profile'
        verbose_name_plural = 'Organisation profile'

    def __str__(self):
        if self.organization_id:
            return f'Organisation Profile ({self.organization.name})'
        return 'Organisation Profile'

    def save(self, *args, **kwargs):
        if not self.organization_id:
            self.pk = 1
        super().save(*args, **kwargs)

    @classmethod
    def get(cls, organization=None):
        from django.db import IntegrityError, connection, transaction
        from .rls import rls_bypass_for_id_generation

        if organization is None:
            from .tenancy import get_current_organization
            organization = get_current_organization()
        if organization is not None:
            existing = cls.objects.filter(organization=organization).first()
            if existing is not None:
                return existing
            try:
                with transaction.atomic(), rls_bypass_for_id_generation():
                    if connection.vendor == 'postgresql':
                        with connection.cursor() as cursor:
                            cursor.execute(
                                "SELECT setval("
                                "pg_get_serial_sequence('core_organisationprofile', 'id'), "
                                "COALESCE((SELECT MAX(id) FROM core_organisationprofile), 1), true)"
                            )
                    obj, _ = cls.objects.get_or_create(organization=organization)
                    return obj
            except IntegrityError:
                return cls.objects.get(organization=organization)
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj


class SavedView(models.Model):
    """A named, reusable list filter, private to the user who saved it.

    A saved view stores only the querystring for a given list (model label), so
    it stays valid as records come and go — it re-runs the filter rather than
    freezing a set of IDs.
    """

    user = models.ForeignKey(
        'core.User', on_delete=models.CASCADE, related_name='saved_views'
    )
    name = models.CharField(max_length=120)
    model_label = models.CharField(max_length=100, db_index=True)
    query_string = models.CharField(max_length=1000, blank=True)
    is_default = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['model_label', 'name']
        verbose_name = 'Saved view'
        verbose_name_plural = 'Saved views'
        constraints = [
            models.UniqueConstraint(
                fields=['user', 'model_label', 'name'],
                name='unique_saved_view_per_user',
            ),
        ]

    def __str__(self):
        return f'{self.name} ({self.model_label})'


class ServiceRun(models.Model):
    """One invocation of a scheduled service (a management command).

    The cron jobs are the only part of the system that can fail with nobody
    watching: they run unattended, print a summary to a terminal nobody reads
    and leave no trace. This row is that trace - what ran, when, whether it
    succeeded, and the counts it reported - so an operator can answer "did
    last night's escalation sweep actually run?" without shell access.

    A run that never finishes (the process was killed) stays ``running``; that
    is the visible signal that something stopped mid-flight.
    """

    STATUS_CHOICES = [
        ('running', 'Running'),
        ('ok', 'OK'),
        ('failed', 'Failed'),
    ]

    service = models.CharField(max_length=100, db_index=True)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default='running')
    started_at = models.DateTimeField(auto_now_add=True, db_index=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    counts = models.JSONField(default=dict, blank=True)
    message = models.TextField(blank=True)

    class Meta:
        ordering = ['-started_at']
        verbose_name = 'Service run'
        verbose_name_plural = 'Service runs'

    def __str__(self):
        return f'{self.service} at {self.started_at:%Y-%m-%d %H:%M} ({self.status})'

    @property
    def duration_seconds(self):
        if self.finished_at is None:
            return None
        return round((self.finished_at - self.started_at).total_seconds(), 1)

    def finish(self, status, message=''):
        self.status = status
        self.message = (message or '')[:2000]
        self.finished_at = timezone.now()
        self.save(update_fields=['status', 'message', 'finished_at', 'counts'])


# Import for Django model discovery
from .settings_model import UserPreference  # noqa
from .audit_log import AuditLog  # noqa
