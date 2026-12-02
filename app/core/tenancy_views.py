"""Multi-tenant portfolio, company switcher, client org management, and Superadmin platform views."""
from __future__ import annotations

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST
from django.views.generic import CreateView, TemplateView, UpdateView

from audits.models import Audit, AuditFinding, EvidenceItem
from core.audit_log import record_audit_event
from core.correlation import get_framework_coverage
from core.input_validation import choice, positive_int, search_query
from core.mixins import (
    AuditorOrSuperadminMixin,
    LeadAuditorOrSuperadminMixin,
    SuperadminOnlyMixin,
)
from core.models import Organization, OrganizationMember, User, real_users
from core.tenancy import (
    get_accessible_organizations,
    set_current_organization,
    user_can_access_organization,
)
from frameworks.models import Framework
from risks.models import Risk


class OrganizationForm(forms.ModelForm):
    assigned_frameworks = forms.ModelMultipleChoiceField(
        queryset=Framework.objects.all().order_by('name'),
        required=False,
        widget=forms.CheckboxSelectMultiple,
        help_text='Select the GRC compliance frameworks in scope for this client organization.',
    )

    class Meta:
        model = Organization
        fields = [
            'name',
            'industry',
            'status',
            'contact_email',
            'assigned_frameworks',
            'notes',
        ]
        widgets = {
            'name':          forms.TextInput(attrs={'class': 'form-control'}),
            'industry':      forms.TextInput(attrs={'class': 'form-control'}),
            'status':        forms.Select(attrs={'class': 'form-select'}),
            'contact_email': forms.EmailInput(attrs={'class': 'form-control'}),
            'notes':         forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
        }


class InviteNewOrgUserForm(forms.Form):
    ROLE_CHOICES = [
        (User.ROLE_COMPLIANCE_OFFICER, 'Compliance Officer (Locked to this company)'),
        (User.ROLE_ORG_ADMIN,          'Organization Admin (Company GRC & DB admin)'),
        (User.ROLE_AUDIT_ASSISTANT,    'Audit Assistant (Can be assigned multiple companies)'),
    ]

    username = forms.CharField(max_length=150, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    email = forms.EmailField(required=False, widget=forms.EmailInput(attrs={'class': 'form-control form-control-sm'}))
    first_name = forms.CharField(max_length=150, required=False, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    last_name = forms.CharField(max_length=150, required=False, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    role = forms.ChoiceField(choices=ROLE_CHOICES, initial=User.ROLE_COMPLIANCE_OFFICER, widget=forms.Select(attrs={'class': 'form-select form-select-sm'}))
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-control form-control-sm', 'autocomplete': 'new-password'}),
        help_text='Minimum 12 characters. User will be asked to rotate on first login.',
    )

    def clean_username(self):
        uname = (self.cleaned_data.get('username') or '').strip()
        if User.objects.filter(username__iexact=uname).exists():
            raise forms.ValidationError('A user with this username already exists.')
        return uname

    def clean_password(self):
        pw = self.cleaned_data.get('password') or ''
        validate_password(pw)
        return pw


class PlatformOrgAdminForm(forms.Form):
    organization = forms.ModelChoiceField(
        queryset=Organization.objects.all().order_by('name'),
        widget=forms.Select(attrs={'class': 'form-select form-select-sm'}),
        empty_label='Select client organization...',
    )
    username = forms.CharField(max_length=150, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    email = forms.EmailField(required=False, widget=forms.EmailInput(attrs={'class': 'form-control form-control-sm'}))
    first_name = forms.CharField(max_length=150, required=False, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    last_name = forms.CharField(max_length=150, required=False, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-control form-control-sm', 'autocomplete': 'new-password'}),
        help_text='Minimum 12 characters.',
    )

    def clean_username(self):
        uname = (self.cleaned_data.get('username') or '').strip()
        if User.objects.filter(username__iexact=uname).exists():
            raise forms.ValidationError('A user with this username already exists.')
        return uname

    def clean_password(self):
        pw = self.cleaned_data.get('password') or ''
        validate_password(pw)
        return pw


class PlatformLeadAuditorForm(forms.Form):
    username = forms.CharField(max_length=150, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    email = forms.EmailField(required=False, widget=forms.EmailInput(attrs={'class': 'form-control form-control-sm'}))
    first_name = forms.CharField(max_length=150, required=False, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    last_name = forms.CharField(max_length=150, required=False, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-control form-control-sm', 'autocomplete': 'new-password'}),
        help_text='Minimum 12 characters.',
    )

    def clean_username(self):
        uname = (self.cleaned_data.get('username') or '').strip()
        if User.objects.filter(username__iexact=uname).exists():
            raise forms.ValidationError('A user with this username already exists.')
        return uname

    def clean_password(self):
        pw = self.cleaned_data.get('password') or ''
        validate_password(pw)
        return pw


class PlatformOrgAdminForm(forms.Form):
    organization = forms.ModelChoiceField(
        queryset=Organization.objects.all().order_by('name'),
        widget=forms.Select(attrs={'class': 'form-select form-select-sm'}),
        empty_label='Select client organization...',
    )
    username = forms.CharField(max_length=150, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    email = forms.EmailField(required=False, widget=forms.EmailInput(attrs={'class': 'form-control form-control-sm'}))
    first_name = forms.CharField(max_length=150, required=False, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    last_name = forms.CharField(max_length=150, required=False, widget=forms.TextInput(attrs={'class': 'form-control form-control-sm'}))
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-control form-control-sm', 'autocomplete': 'new-password'}),
        help_text='Minimum 12 characters.',
    )

    def clean_username(self):
        uname = (self.cleaned_data.get('username') or '').strip()
        if User.objects.filter(username__iexact=uname).exists():
            raise forms.ValidationError('A user with this username already exists.')
        return uname

    def clean_password(self):
        pw = self.cleaned_data.get('password') or ''
        validate_password(pw)
        return pw


def _build_org_card_metrics(org: Organization) -> dict:
    """Compute real-time compliance %, audits, pending evidence, and risk counts for an org."""
    frameworks = list(org.assigned_frameworks.all())
    if not frameworks:
        frameworks = list(Framework.objects.all())

    if frameworks:
        total_pct = 0
        for fw in frameworks:
            total_pct += get_framework_coverage(fw, organization=org)['percent']
        compliance_pct = round(total_pct / len(frameworks))
    else:
        compliance_pct = 0

    active_audits = Audit.objects.filter(organization=org).exclude(
        status__in=('complete', 'approved')
    ).count()
    pending_evidence = EvidenceItem.objects.filter(
        organization=org,
        review_status__in=('ready_for_review', 'prelim_verified'),
    ).count()
    open_findings = AuditFinding.objects.filter(organization=org).exclude(
        status__in=('resolved', 'closed', 'accepted')
    ).count()
    critical_risks = (
        Risk.objects.filter(organization=org)
        .exclude(status='closed')
        .filter(inherent_score__gte=12)
        .count()
    )
    officer_count = org.memberships.filter(role_in_org=User.ROLE_COMPLIANCE_OFFICER).count()
    assistant_count = org.memberships.filter(role_in_org=User.ROLE_AUDIT_ASSISTANT).count()

    return {
        'org': org,
        'compliance_pct': compliance_pct,
        'framework_count': org.assigned_frameworks.count(),
        'active_audits': active_audits,
        'pending_evidence': pending_evidence,
        'open_findings': open_findings,
        'critical_risks': critical_risks,
        'officer_count': officer_count,
        'assistant_count': assistant_count,
        'member_count': org.memberships.count(),
    }


class PortfolioDashboardView(AuditorOrSuperadminMixin, TemplateView):
    """Multi-Company Portfolio Home for Lead Auditors, Audit Assistants, and Superadmins."""

    template_name = 'core/portfolio.html'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        user = self.request.user
        qs = get_accessible_organizations(user).prefetch_related('assigned_frameworks', 'memberships')

        q = search_query(self.request.GET.get('q', ''))
        if q:
            qs = qs.filter(Q(name__icontains=q) | Q(industry__icontains=q))
        status_filter = choice(
            self.request.GET.get('status'),
            {code for code, _ in Organization.STATUS_CHOICES},
            'status',
            allow_blank=True,
        )
        if status_filter:
            qs = qs.filter(status=status_filter)

        cards = [_build_org_card_metrics(org) for org in qs]
        ctx.update({
            'org_cards': cards,
            'search_query': q,
            'selected_status': status_filter,
            'status_choices': Organization.STATUS_CHOICES,
            'total_orgs': len(cards),
            'total_active_audits': sum(c['active_audits'] for c in cards),
            'total_pending_evidence': sum(c['pending_evidence'] for c in cards),
            'total_critical_risks': sum(c['critical_risks'] for c in cards),
            'avg_compliance_pct': (
                round(sum(c['compliance_pct'] for c in cards) / len(cards))
                if cards else 0
            ),
        })
        return ctx


@login_required
@require_POST
def switch_organization(request):
    """Switch active client organization in session (Lead Auditor / Audit Assistant / Superadmin)."""
    user = request.user
    if not getattr(user, 'can_switch_organizations', False):
        raise PermissionDenied('Compliance Officers cannot switch client organizations.')

    raw_id = (request.POST.get('organization_id') or '').strip()
    next_url = (request.POST.get('next') or '').strip()
    if next_url and not url_has_allowed_host_and_scheme(
        next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        next_url = ''

    if raw_id == 'global':
        if not getattr(user, 'is_superadmin', False):
            raise PermissionDenied('Only Superadmins may switch to Global Platform mode.')
        request.session.pop('active_organization_id', None)
        set_current_organization(None)
        messages.info(request, 'Switched to Global Platform view.')
        return redirect(next_url or reverse('core:platform_dashboard'))

    try:
        org_pk = int(raw_id)
    except (TypeError, ValueError):
        raise PermissionDenied('Invalid organization selection.')

    if not user_can_access_organization(user, org_pk):
        raise PermissionDenied('You do not have access to this client organization.')

    org = get_object_or_404(Organization, pk=org_pk)
    request.session['active_organization_id'] = org.pk
    set_current_organization(org)
    messages.success(request, f'Active workspace switched to "{org.name}".')
    return redirect(next_url or reverse('core:dashboard'))


@login_required
@require_POST
def exit_organization(request):
    """Return to Layer 1 Hub by clearing the active client organization from session."""
    user = request.user
    if not getattr(user, 'can_switch_organizations', False):
        raise PermissionDenied('Compliance Officers cannot exit their assigned organization.')

    request.session.pop('active_organization_id', None)
    set_current_organization(None)
    target = (request.POST.get('target') or '').strip()
    messages.info(
        request,
        'Returned to Workspace Hub. Select a client organization to open its GRC workspace.',
    )
    if target == 'platform' and getattr(user, 'is_superadmin', False):
        return redirect('core:platform_dashboard')
    return redirect('core:portfolio')


class OrganizationCreateView(LeadAuditorOrSuperadminMixin, CreateView):
    """Onboard a new client organization (Lead Auditor / Superadmin only)."""

    model = Organization
    form_class = OrganizationForm
    template_name = 'core/organization_form.html'

    def form_valid(self, form):
        form.instance.created_by_auditor = self.request.user
        response = super().form_valid(form)
        self.object.get_default_department()
        OrganizationMember.objects.get_or_create(
            user=self.request.user,
            organization=self.object,
            defaults={
                'role_in_org': User.ROLE_LEAD_AUDITOR,
                'invited_by': self.request.user,
            },
        )
        self.request.session['active_organization_id'] = self.object.pk
        messages.success(
            self.request,
            f'Client organization "{self.object.name}" onboarded and activated.',
        )
        return response

    def get_success_url(self):
        return reverse('core:org_members', kwargs={'pk': self.object.pk})


class OrganizationUpdateView(LeadAuditorOrSuperadminMixin, UpdateView):
    """Update a client organization's profile and framework scope."""

    model = Organization
    form_class = OrganizationForm
    template_name = 'core/organization_form.html'

    def get_queryset(self):
        return get_accessible_organizations(self.request.user)

    def form_valid(self, form):
        response = super().form_valid(form)
        messages.success(self.request, f'Updated organization "{self.object.name}".')
        return response

    def get_success_url(self):
        return reverse('core:portfolio')


class OrganizationMembersView(LeadAuditorOrSuperadminMixin, TemplateView):
    """Invite Compliance Officers / Audit Assistants and manage org team members."""

    template_name = 'core/organization_members.html'

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        if not (getattr(request.user, 'is_superadmin', False) or getattr(request.user, 'is_lead_auditor', False)):
            raise PermissionDenied
        self.org = get_object_or_404(
            get_accessible_organizations(request.user),
            pk=kwargs['pk'],
        )
        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        memberships = self.org.memberships.select_related('user', 'invited_by').order_by(
            'role_in_org', 'user__username'
        )
        existing_ids = set(memberships.values_list('user_id', flat=True))
        available_auditors = (
            real_users()
            .filter(
                is_active=True,
                role__in=(User.ROLE_AUDIT_ASSISTANT, User.ROLE_LEAD_AUDITOR),
            )
            .exclude(pk__in=existing_ids)
            .order_by('username')
        )
        ctx.update({
            'org': self.org,
            'memberships': memberships,
            'available_auditors': available_auditors,
            'invite_form': kwargs.get('invite_form') or InviteNewOrgUserForm(),
        })
        return ctx

    def post(self, request, *args, **kwargs):
        action = request.POST.get('action', '')
        default_dept = self.org.get_default_department()

        if action == 'assign_existing':
            uid = positive_int(request.POST.get('user_id'), 'user_id')
            target = get_object_or_404(
                real_users().filter(
                    is_active=True,
                    role__in=(User.ROLE_AUDIT_ASSISTANT, User.ROLE_LEAD_AUDITOR),
                ),
                pk=uid,
            )
            OrganizationMember.objects.get_or_create(
                user=target,
                organization=self.org,
                defaults={'role_in_org': target.role, 'invited_by': request.user},
            )
            messages.success(
                request,
                f'Assigned {target.username} ({target.role_label}) to {self.org.name}.',
            )
            return redirect('core:org_members', pk=self.org.pk)

        if action == 'invite_new':
            form = InviteNewOrgUserForm(request.POST)
            if form.is_valid():
                cd = form.cleaned_data
                new_user = User.objects.create_user(
                    username=cd['username'],
                    email=cd.get('email', ''),
                    password=cd['password'],
                    first_name=cd.get('first_name', ''),
                    last_name=cd.get('last_name', ''),
                    role=cd['role'],
                    account_status='active',
                    department=default_dept,
                    must_change_password=True,
                )
                OrganizationMember.objects.create(
                    user=new_user,
                    organization=self.org,
                    role_in_org=cd['role'],
                    invited_by=request.user,
                )
                record_audit_event(
                    action='created',
                    actor=request.user,
                    app_label='core',
                    model_name='organizationmember',
                    model_label='Organization Member',
                    object_id=str(new_user.pk),
                    object_repr=f'{new_user.username} @ {self.org.name}',
                    organization=self.org,
                    summary=f'Invited {new_user.username} ({new_user.role_label}) to {self.org.name}.',
                    request=request,
                )
                messages.success(
                    request,
                    f'Created and invited {new_user.username} as {new_user.role_label}.',
                )
                return redirect('core:org_members', pk=self.org.pk)
            return self.render_to_response(self.get_context_data(invite_form=form))

        if action == 'remove':
            member_id = positive_int(request.POST.get('member_id'), 'member_id')
            member = get_object_or_404(OrganizationMember, pk=member_id, organization=self.org)
            if member.user_id == request.user.pk and not request.user.is_superadmin:
                messages.error(request, 'You cannot remove yourself from your own organization.')
            else:
                target_user = member.user
                uname = target_user.username
                member.delete()
                if (
                    target_user.department_id
                    and getattr(target_user.department, 'organization_id', None) == self.org.pk
                ):
                    target_user.department = None
                    target_user.save(update_fields=['department'])
                if target_user.is_compliance_officer:
                    target_user.revoke_sessions()
                messages.success(request, f'Removed {uname} from {self.org.name}.')
            return redirect('core:org_members', pk=self.org.pk)

        messages.error(request, 'Unknown member action.')
        return redirect('core:org_members', pk=self.org.pk)


class OrganizationFrameworksView(LeadAuditorOrSuperadminMixin, TemplateView):
    """Assign GRC compliance frameworks to a specific client organization."""

    template_name = 'core/organization_frameworks.html'

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        if not (getattr(request.user, 'is_superadmin', False) or getattr(request.user, 'is_lead_auditor', False)):
            raise PermissionDenied
        self.org = get_object_or_404(
            get_accessible_organizations(request.user),
            pk=kwargs['pk'],
        )
        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        assigned_ids = set(self.org.assigned_frameworks.values_list('pk', flat=True))
        fw_rows = [
            {
                'framework': fw,
                'assigned': fw.pk in assigned_ids,
                'coverage': get_framework_coverage(fw, organization=self.org),
            }
            for fw in Framework.objects.all().order_by('name')
        ]
        ctx.update({
            'org': self.org,
            'framework_rows': fw_rows,
            'assigned_count': len(assigned_ids),
        })
        return ctx

    def post(self, request, *args, **kwargs):
        raw_ids = request.POST.getlist('frameworks')
        selected_ids = []
        for raw in raw_ids:
            try:
                selected_ids.append(int(raw))
            except (TypeError, ValueError):
                continue
        frameworks = Framework.objects.filter(pk__in=selected_ids)
        self.org.assigned_frameworks.set(frameworks)
        record_audit_event(
            action='updated',
            actor=request.user,
            app_label='core',
            model_name='organization',
            model_label='Client Organization',
            object_id=str(self.org.pk),
            object_repr=self.org.name,
            organization=self.org,
            summary=f'Updated framework scope ({frameworks.count()} frameworks assigned).',
            request=request,
        )
        messages.success(
            request,
            f'Assigned {frameworks.count()} framework(s) to {self.org.name}.',
        )
        return redirect('core:org_frameworks', pk=self.org.pk)


class PlatformAdminDashboardView(SuperadminOnlyMixin, TemplateView):
    """Superadmin Platform Management Panel: analytics, Lead Auditors & global organizations."""

    template_name = 'core/platform_dashboard.html'

    def get_context_data(self, **kwargs):
        from core.audit_log import AuditLog

        ctx = super().get_context_data(**kwargs)
        all_orgs = list(
            Organization.objects.select_related('created_by_auditor')
            .prefetch_related('memberships', 'assigned_frameworks')
            .order_by('name')
        )
        lead_auditors = list(
            real_users()
            .filter(role=User.ROLE_LEAD_AUDITOR)
            .prefetch_related('organization_memberships', 'created_organizations')
            .order_by('username')
        )
        org_admins = list(
            real_users()
            .filter(role=User.ROLE_ORG_ADMIN)
            .select_related('department__organization')
            .prefetch_related('organization_memberships__organization')
            .order_by('username')
        )
        assistants = real_users().filter(role=User.ROLE_AUDIT_ASSISTANT).count()
        officers = real_users().filter(role=User.ROLE_COMPLIANCE_OFFICER).count()

        today = timezone.localdate()
        ctx.update({
            'all_orgs': all_orgs,
            'lead_auditors': lead_auditors,
            'org_admins': org_admins,
            'auditor_form': kwargs.get('auditor_form') or PlatformLeadAuditorForm(),
            'org_admin_form': kwargs.get('org_admin_form') or PlatformOrgAdminForm(),
            'total_orgs': len(all_orgs),
            'active_orgs': sum(1 for o in all_orgs if o.status == 'active'),
            'lead_auditor_count': len(lead_auditors),
            'org_admin_count': len(org_admins),
            'pending_auditors_count': sum(1 for u in lead_auditors if u.account_status == 'pending'),
            'assistant_count': assistants,
            'officer_count': officers,
            'global_audits_count': Audit.objects.count(),
            'global_open_risks_count': Risk.objects.exclude(status='closed').count(),
            'today_audit_events': AuditLog.objects.filter(timestamp__date=today).count(),
        })
        return ctx


@login_required
@require_POST
def platform_create_lead_auditor(request):
    """Create a new Lead Auditor account from the Superadmin Platform Panel."""
    if not getattr(request.user, 'is_superadmin', False):
        raise PermissionDenied
    form = PlatformLeadAuditorForm(request.POST)
    if not form.is_valid():
        view = PlatformAdminDashboardView()
        view.request = request
        return view.render_to_response(view.get_context_data(auditor_form=form))

    cd = form.cleaned_data
    auditor = User.objects.create_user(
        username=cd['username'],
        email=cd.get('email', ''),
        password=cd['password'],
        first_name=cd.get('first_name', ''),
        last_name=cd.get('last_name', ''),
        role=User.ROLE_LEAD_AUDITOR,
        account_status='active',
        is_hod=True,
        must_change_password=True,
    )
    record_audit_event(
        action='created',
        actor=request.user,
        app_label='core',
        model_name='user',
        model_label='User',
        object_id=str(auditor.pk),
        object_repr=auditor.username,
        summary=f'Superadmin created Lead Auditor {auditor.username}.',
        request=request,
    )
    messages.success(request, f'Lead Auditor "{auditor.username}" created.')
    return redirect('core:platform_dashboard')


@login_required
@require_POST
def platform_create_org_admin(request):
    """Create an Organization Admin locked to one specific client organization."""
    if not getattr(request.user, 'is_superadmin', False):
        raise PermissionDenied
    form = PlatformOrgAdminForm(request.POST)
    if not form.is_valid():
        view = PlatformAdminDashboardView()
        view.request = request
        return view.render_to_response(view.get_context_data(org_admin_form=form))

    cd = form.cleaned_data
    org = cd['organization']
    default_dept = org.get_default_department()
    org_admin = User.objects.create_user(
        username=cd['username'],
        email=cd.get('email', ''),
        password=cd['password'],
        first_name=cd.get('first_name', ''),
        last_name=cd.get('last_name', ''),
        role=User.ROLE_ORG_ADMIN,
        account_status='active',
        department=default_dept,
        is_hod=True,
        must_change_password=True,
    )
    OrganizationMember.objects.create(
        user=org_admin,
        organization=org,
        role_in_org=User.ROLE_ORG_ADMIN,
        invited_by=request.user,
    )
    record_audit_event(
        action='created',
        actor=request.user,
        app_label='core',
        model_name='user',
        model_label='Organization Admin',
        object_id=str(org_admin.pk),
        object_repr=f'{org_admin.username} @ {org.name}',
        organization=org,
        summary=f'Superadmin created Organization Admin {org_admin.username} for {org.name}.',
        request=request,
    )
    messages.success(request, f'Organization Admin "{org_admin.username}" created for {org.name}.')
    return redirect('core:platform_dashboard')


@login_required
@require_POST
def platform_auditor_action(request, pk):
    """Approve, suspend, reactivate, or revoke sessions on a Lead Auditor account."""
    if not getattr(request.user, 'is_superadmin', False):
        raise PermissionDenied
    target = get_object_or_404(real_users(), pk=pk)
    if target.is_superadmin:
        raise PermissionDenied('Cannot suspend/modify Superadmin accounts from this panel.')

    action = choice(
        request.POST.get('action'),
        {'approve', 'suspend', 'reactivate', 'revoke_sessions'},
        'action',
    )
    if action in ('approve', 'reactivate'):
        target.account_status = 'active'
        target.is_active = True
        target.save(update_fields=['account_status', 'is_active'])
        messages.success(request, f'{target.username} is now Active.')
    elif action == 'suspend':
        target.account_status = 'suspended'
        target.is_active = False
        target.save(update_fields=['account_status', 'is_active'])
        target.revoke_sessions()
        messages.warning(request, f'{target.username} has been suspended and signed out.')
    elif action == 'revoke_sessions':
        target.revoke_sessions()
        messages.info(request, f'Active sessions revoked for {target.username}.')

    record_audit_event(
        action='sessions_revoked' if action == 'revoke_sessions' else 'updated',
        actor=request.user,
        app_label='auth',
        model_name='user',
        model_label='Lead Auditor Account',
        object_id=str(target.pk),
        object_repr=target.username,
        summary=f'Platform Superadmin ran "{action}" on {target.username}.',
        request=request,
    )
    return redirect('core:platform_dashboard')


@login_required
@require_POST
def platform_org_status(request, pk):
    """Update a client organization's platform lifecycle status."""
    if not getattr(request.user, 'is_superadmin', False):
        raise PermissionDenied
    org = get_object_or_404(Organization, pk=pk)
    new_status = choice(
        request.POST.get('status'),
        {code for code, _ in Organization.STATUS_CHOICES},
        'status',
    )
    old_status = org.status
    org.status = new_status
    org.save(update_fields=['status', 'updated_at'])
    record_audit_event(
        action='updated',
        actor=request.user,
        app_label='core',
        model_name='organization',
        model_label='Client Organization',
        object_id=str(org.pk),
        object_repr=org.name,
        organization=org,
        changes=[{'field': 'status', 'label': 'Status', 'old': old_status, 'new': new_status}],
        summary=f'Changed organization status ({old_status} -> {new_status}).',
        request=request,
    )
    messages.success(request, f'{org.name} status updated to {org.get_status_display()}.')
    return redirect('core:platform_dashboard')
