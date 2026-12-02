import logging
from collections import Counter

from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.auth.models import Group
from django.db.models import Count, Exists, OuterRef, Q
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.utils import timezone
from django.views.generic import CreateView, ListView, TemplateView, UpdateView

from assets.models import Asset
from audits.models import ActionItem
from controls.models import Control
from core.correlation import get_framework_coverage
from core.dashboard_data import compute_trends
from core.mixins import (
    HODOrSuperuserMixin,
    OrgAdminOrSuperuserMixin,
    SuperuserOnlyMixin,
    scope_queryset,
    user_has_org_read,
)
from frameworks.models import Framework
from policies.models import Policy, PolicyAttestation
from risks.models import Risk, RiskException
from vendors.models import Vendor
from vulnerabilities.models import Finding

from .forms import CustomUserChangeForm, CustomUserCreationForm, DepartmentForm
from .input_validation import choice, positive_int, search_query
from .models import Department, User, real_users

logger = logging.getLogger(__name__)


def _severity_band(score):
    """Delegates to the single source of truth in risks.services."""
    from risks.services import severity_band
    return severity_band(score)


# ============================================================
# DASHBOARD
# ============================================================

class DashboardView(LoginRequiredMixin, TemplateView):
    template_name = 'core/dashboard.html'

    def dispatch(self, request, *args, **kwargs):
        if (
            request.user.is_authenticated
            and getattr(request.user, 'is_auditor', False)
            and getattr(request, 'organization', None) is None
        ):
            return redirect('core:portfolio')
        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        user = self.request.user
        active_org = getattr(self.request, 'organization', None)

        # Refresh ticket alerts. Best-effort: a failure here must never take
        # the dashboard down, but it must be logged rather than swallowed.
        # Throttled — a full scan on every dashboard load would re-walk the
        # risk/control/finding set for every page view.
        try:
            from tickets.alerts import scan_and_create_tickets_throttled
            scan_and_create_tickets_throttled()
        except Exception:
            logger.exception('Ticket alert scan failed during dashboard render')

        assets = scope_queryset(Asset.objects.filter(is_active=True), user)
        risks = scope_queryset(Risk.objects.select_related('category'), user)
        active_risks = risks.exclude(status='closed')
        # Materialise once: the value is iterated several times below, and each
        # pass over a lazy queryset would otherwise be another full query.
        active_list = list(active_risks)
        controls = scope_queryset(Control.objects.all(), user)
        policies = scope_queryset(Policy.objects.all(), user)
        vendors = scope_queryset(Vendor.objects.filter(status='active'), user)
        findings = scope_queryset(Finding.objects.all(), user)
        actions = scope_queryset(ActionItem.objects.all(), user)

        # Heatmap (active risks only — closed risks are not live exposure).
        # One GROUP BY instead of 25 COUNT queries.
        heatmap_cells = {
            (row['likelihood'], row['impact']): row['n']
            for row in active_risks.values('likelihood', 'impact').annotate(n=Count('id'))
        }
        heatmap = []
        for impact in range(5, 0, -1):
            row = []
            for likelihood in range(1, 6):
                score = likelihood * impact
                row.append({
                    'likelihood': likelihood,
                    'impact': impact,
                    'count': heatmap_cells.get((likelihood, impact), 0),
                    'band': _severity_band(score),
                    'score': score,
                })
            heatmap.append(row)

        # Category distribution (active risks)
        category_counts = Counter(
            r.category.name if r.category_id else 'Uncategorised' for r in active_list
        )
        category_labels = list(category_counts.keys())
        category_values = list(category_counts.values())

        # Control status
        control_status_counts = Counter(controls.values_list('status', flat=True))
        control_status_data = {
            'planned':         control_status_counts.get('planned', 0),
            'implemented':     control_status_counts.get('implemented', 0),
            'not_implemented': control_status_counts.get('not_implemented', 0),
            'not_applicable':  control_status_counts.get('not_applicable', 0),
        }

        # Trends (6 calendar months). This also supplies the "risks added"
        # chart — the two were previously computed with separate loops, which
        # doubled the query cost for identical numbers.
        today = timezone.localdate()
        trends = compute_trends(risks, findings, actions, months=6)
        month_labels = trends['trend_labels']
        month_values = trends['risks_created_trend']

        # Framework coverage (scoped to active client organization if set)
        if active_org is not None and active_org.assigned_frameworks.exists():
            fw_qs = active_org.assigned_frameworks.all().order_by('name')
        else:
            fw_qs = Framework.objects.all().order_by('name')
        framework_rows = [
            (fw, get_framework_coverage(fw, organization=active_org))
            for fw in fw_qs
        ]

        # Severity summary (active risks) — bands come from risks.services.
        severity_summary = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
        for r in active_list:
            severity_summary[_severity_band(r.inherent_score)] += 1

        # Top risky assets (active risks only)
        asset_rows = []
        for asset in assets.select_related('owner_dept', 'vendor').prefetch_related('risks'):
            asset_risks = [r for r in asset.risks.all() if r.status != 'closed']
            if not asset_risks:
                continue
            max_residual = max((r.residual_score or 0) for r in asset_risks)
            sum_residual = sum((r.residual_score or 0) for r in asset_risks)
            breached = any(r.appetite_breached for r in asset_risks)
            exposure = max_residual * (asset.criticality or 1)
            asset_rows.append({
                'asset': asset,
                'risk_count': len(asset_risks),
                'max_residual': max_residual,
                'sum_residual': sum_residual,
                'breached': breached,
                'exposure': exposure,
                'top_risk': max(asset_risks, key=lambda r: r.residual_score or 0),
            })
        asset_rows.sort(key=lambda x: -x['exposure'])

        ctx.update({
            'asset_count': assets.count(),
            'risk_count': risks.count(),
            'open_risk_count': active_risks.count(),
            'breached_count': active_risks.filter(appetite_breached=True).count(),
            'control_count': controls.count(),
            'implemented_control_count': controls.filter(status='implemented').count(),
            'operational_control_count': controls.filter(
                lifecycle_status__in=['operational', 'monitored', 'reviewed']
            ).count(),
            'effective_control_count': controls.filter(
                effectiveness_rating='effective'
            ).count(),
            'policy_count': policies.count(),
            'vendor_count': vendors.count(),
            'top_risks': active_risks.order_by('-residual_score')[:5],
            'recent_assets': assets.order_by('-created_at')[:5],
            'top_risky_assets': asset_rows[:8],
            'framework_rows': framework_rows,
            'is_super': user.is_superuser,
            'heatmap': heatmap,
            'severity_summary': severity_summary,
            # Passed to json_script in the template (safe inline JSON)
            'category_labels': category_labels,
            'category_values': category_values,
            'control_status_data': control_status_data,
            'month_labels': month_labels,
            'month_values': month_values,
        })

        # ---------- Ticket widget stats ----------
        try:
            from tickets.models import Ticket
            ticket_qs = scope_queryset(Ticket.objects.all(), user)
            open_statuses = ['open', 'assigned', 'in_progress', 'blocked']
            open_tickets = ticket_qs.filter(status__in=open_statuses)

            ctx['ticket_open_count'] = open_tickets.count()
            ctx['ticket_critical_count'] = open_tickets.filter(priority=4).count()
            ctx['ticket_high_count'] = open_tickets.filter(priority=3).count()
            ctx['ticket_unassigned_count'] = open_tickets.filter(assigned_to__isnull=True).count()
            ctx['ticket_my_count'] = open_tickets.filter(assigned_to=user).count()
            ctx['ticket_overdue_count'] = sum(1 for t in open_tickets if t.is_overdue)
            ctx['recent_tickets'] = open_tickets.select_related(
                'owner_dept', 'assigned_to'
            ).order_by('-priority', 'due_date', '-created_at')[:5]
        except Exception:
            logger.exception('Ticket widget failed to render')
            ctx.update({
                'ticket_open_count': 0,
                'ticket_critical_count': 0,
                'ticket_high_count': 0,
                'ticket_unassigned_count': 0,
                'ticket_my_count': 0,
                'ticket_overdue_count': 0,
                'recent_tickets': [],
            })

        # ---------- Incident widget stats ----------
        try:
            from incidents.models import Incident
            incident_qs = scope_queryset(Incident.objects.all(), user)
            open_incidents = incident_qs.exclude(status='closed')

            ctx['incident_open_count'] = open_incidents.count()
            ctx['incident_critical_count'] = open_incidents.filter(
                severity__in=['critical', 'high']).count()
            ctx['incident_breach_count'] = open_incidents.filter(
                incident_type='data_breach').count()
            ctx['incident_sla_count'] = sum(
                1 for i in open_incidents if i.sla_breached)
            ctx['recent_incidents'] = open_incidents.select_related(
                'owner_dept', 'handler'
            ).order_by('detected_at')[:5]
        except Exception:
            logger.exception('Incident widget failed to render')
            ctx.update({
                'incident_open_count': 0,
                'incident_critical_count': 0,
                'incident_breach_count': 0,
                'incident_sla_count': 0,
                'recent_incidents': [],
            })

        # Trend charts
        ctx.update(trends)

        # ---------- Role-driven workspace hub (My Tasks / HOD Approvals Queue) ----------
        approved_policies = scope_queryset(Policy.objects.filter(status='approved'), user)
        if not user.is_superuser and active_org is None:
            audience_q = Q(applies_to_departments__isnull=True, organization__isnull=True)
            if user.department_id:
                audience_q |= Q(applies_to_departments=user.department) | Q(owner_dept=user.department)
            approved_policies = Policy.objects.filter(status='approved').filter(audience_q).distinct()
        attested_sub = PolicyAttestation.objects.filter(
            policy=OuterRef('pk'), user=user, version=OuterRef('version'),
        )
        pending_att_qs = approved_policies.annotate(
            already_attested=Exists(attested_sub)
        ).filter(already_attested=False).order_by('code')
        ctx['my_pending_attestations_count'] = pending_att_qs.count()
        ctx['my_pending_attestations'] = list(pending_att_qs[:5])

        # ---------- Compliance Officer Client Portal Summary ----------
        if getattr(user, 'is_compliance_officer', False) and active_org is not None:
            from audits.models import AuditFinding as _AF, EvidenceItem as _EI
            from tickets.models import Ticket as _TKT

            ev_base = scope_queryset(_EI.objects.all(), user)
            af_base = scope_queryset(_AF.objects.all(), user).exclude(status__in=('closed', 'accepted'))
            act_base = scope_queryset(ActionItem.objects.all(), user).exclude(status__in=('completed', 'cancelled'))
            tkt_base = scope_queryset(_TKT.objects.all(), user).filter(
                status__in=('open', 'assigned', 'in_progress', 'ready_for_review', 'blocked')
            )
            ctx['client_evidence_action_needed'] = list(
                ev_base.filter(review_status__in=('draft', 'needs_revision')).order_by('-created_at')[:6]
            )
            ctx['client_evidence_action_count'] = ev_base.filter(
                review_status__in=('draft', 'needs_revision')
            ).count()
            ctx['client_open_audit_findings'] = list(af_base.order_by('due_date', '-severity')[:6])
            ctx['client_open_audit_findings_count'] = af_base.count()
            ctx['client_open_actions'] = list(act_base.order_by('due_date', '-priority')[:6])
            ctx['client_open_actions_count'] = act_base.count()
            ctx['client_open_tickets'] = list(tkt_base.order_by('due_date', '-priority')[:6])
            ctx['client_avg_compliance'] = (
                round(sum(c['percent'] for _, c in framework_rows) / len(framework_rows))
                if framework_rows else 0
            )

        try:
            from tickets.models import Ticket

            my_ticket_qs = scope_queryset(Ticket.objects.all(), user).filter(
                assigned_to=user, status__in=['open', 'assigned', 'in_progress', 'blocked'],
            ).order_by('due_date', '-priority', '-created_at')
            ctx['my_assigned_tickets_count'] = my_ticket_qs.count()
            ctx['my_assigned_tickets'] = list(my_ticket_qs[:5])
        except Exception:
            ctx['my_assigned_tickets_count'] = 0
            ctx['my_assigned_tickets'] = []

        try:
            from incidents.models import Incident

            inc_base = scope_queryset(Incident.objects.all(), user).exclude(status='closed')
            my_inc_qs = inc_base.filter(handler=user).order_by('detected_at')
            if not my_inc_qs.exists():
                my_inc_qs = inc_base.order_by('detected_at')
            ctx['my_open_incidents_count'] = my_inc_qs.count()
            ctx['my_open_incidents'] = list(my_inc_qs[:5])
        except Exception:
            ctx['my_open_incidents_count'] = 0
            ctx['my_open_incidents'] = []

        if user.is_hod or user.is_superuser:
            app_pol_qs = scope_queryset(Policy.objects.filter(status='review'), user).order_by('code')
            app_exc_qs = scope_queryset(
                RiskException.objects.filter(status='pending').select_related('risk'),
                user,
                field='risk__owner_dept',
            ).order_by('expiry_date')
            app_breach_qs = active_risks.filter(appetite_breached=True).order_by('-residual_score')
            try:
                from tickets.models import Ticket

                overdue_tkt_qs = scope_queryset(Ticket.objects.all(), user).filter(
                    status__in=['open', 'assigned', 'in_progress', 'blocked'],
                    due_date__isnull=False,
                    due_date__lt=today,
                ).order_by('due_date', '-priority')
                overdue_tkt_count = overdue_tkt_qs.count()
                overdue_tkt_list = list(overdue_tkt_qs[:5])
            except Exception:
                overdue_tkt_count = 0
                overdue_tkt_list = []

            ctx['approval_policies_count'] = app_pol_qs.count()
            ctx['approval_policies'] = list(app_pol_qs[:5])
            ctx['approval_exceptions_count'] = app_exc_qs.count()
            ctx['approval_exceptions'] = list(app_exc_qs[:5])
            ctx['approval_breached_count'] = app_breach_qs.count()
            ctx['approval_breached_risks'] = list(app_breach_qs[:5])
            ctx['approval_overdue_tickets_count'] = overdue_tkt_count
            ctx['approval_overdue_tickets'] = overdue_tkt_list
            ctx['approvals_total_count'] = (
                ctx['approval_policies_count']
                + ctx['approval_exceptions_count']
                + ctx['approval_breached_count']
                + overdue_tkt_count
            )
        else:
            ctx['approvals_total_count'] = 0

        return ctx


# ============================================================
# GLOBAL SEARCH (command palette)
# ============================================================

@login_required
def global_search(request):
    q = search_query(request.GET.get('q', ''))
    user = request.user

    results = {
        'assets': [], 'risks': [], 'controls': [], 'policies': [], 'vendors': [],
        'findings': [], 'audit_findings': [], 'audits': [], 'frameworks': [],
        'kris': [], 'tickets': [], 'actors': [],
    }

    if q:
        from audits.models import Audit, AuditFinding
        from kris.models import KRI
        from risks.views import risk_search_filter
        from tickets.models import Ticket
        from threatintel.models import ThreatActor

        results['assets'] = list(
            scope_queryset(Asset.objects.all(), user).filter(
                Q(name__icontains=q) | Q(description__icontains=q) | Q(asset_id__icontains=q)
            )[:5]
        )
        results['risks'] = list(
            scope_queryset(Risk.objects.all(), user).filter(
                risk_search_filter(q)
            )[:5]
        )
        results['controls'] = list(
            scope_queryset(Control.objects.all(), user).filter(
                Q(code__icontains=q) | Q(name__icontains=q)
            )[:5]
        )
        results['policies'] = list(
            scope_queryset(Policy.objects.all(), user).filter(
                Q(code__icontains=q) | Q(title__icontains=q)
            )[:5]
        )
        results['vendors'] = list(
            scope_queryset(Vendor.objects.all(), user).filter(
                Q(name__icontains=q) | Q(description__icontains=q)
            )[:5]
        )
        results['findings'] = list(
            scope_queryset(
                Finding.objects.select_related('vulnerability', 'asset'), user
            ).filter(
                Q(vulnerability__cve_id__icontains=q)
                | Q(vulnerability__title__icontains=q)
                | Q(asset__name__icontains=q)
            )[:5]
        )
        results['audit_findings'] = list(
            scope_queryset(
                AuditFinding.objects.select_related('audit', 'related_control'), user
            ).filter(
                Q(title__icontains=q) | Q(description__icontains=q)
            )[:5]
        )
        results['audits'] = list(
            scope_queryset(Audit.objects.all(), user).filter(
                Q(name__icontains=q)
            )[:5]
        )
        results['frameworks'] = list(
            Framework.objects.filter(name__icontains=q)[:5]
        )
        results['kris'] = list(
            scope_queryset(KRI.objects.all(), user).filter(
                Q(name__icontains=q)
            )[:5]
        )
        results['tickets'] = list(
            scope_queryset(Ticket.objects.all(), user).filter(
                Q(title__icontains=q) | Q(ticket_id__icontains=q)
            )[:5]
        )
        results['actors'] = list(
            ThreatActor.objects.filter(name__icontains=q)[:5]
        )

    total = sum(len(v) for v in results.values())
    return render(request, 'core/_search_results.html', {
        'q': q,
        'results': results,
        'total': total,
    })


# ============================================================
# ADMIN UI — users / departments / roles
# ============================================================

class UserListView(HODOrSuperuserMixin, ListView):
    model = User
    template_name = 'core/users_list.html'
    context_object_name = 'users'
    paginate_by = 25

    def get_paginate_by(self, queryset):
        pref = getattr(self.request.user, 'preference', None)
        if pref and getattr(pref, 'items_per_page', None):
            return pref.items_per_page
        return self.paginate_by

    def _visible_base_users(self):
        from .tenancy import (
            get_accessible_organizations,
            organization_user_ids,
            resolve_user_active_organization,
        )

        user = self.request.user
        active_org = resolve_user_active_organization(
            user, organization=getattr(self.request, 'organization', None)
        )
        if active_org is not None:
            qs = real_users().filter(pk__in=organization_user_ids(active_org))
            if not getattr(user, 'is_superadmin', False):
                qs = qs.filter(is_superuser=False).exclude(role=User.ROLE_SUPERADMIN)
            return qs
        if getattr(user, 'is_auditor', False):
            acc_orgs = list(get_accessible_organizations(user))
            ids = set()
            for org in acc_orgs:
                ids |= organization_user_ids(org)
            return real_users().filter(pk__in=ids) if ids else real_users().none()
        return scope_queryset(real_users(), user, field='department')

    def get_queryset(self):
        qs = self._visible_base_users().select_related('department', 'mfa').prefetch_related(
            'groups', 'organization_memberships__organization'
        )
        q = search_query(self.request.GET.get('q', ''))
        if q:
            qs = qs.filter(
                Q(username__icontains=q) | Q(email__icontains=q) | Q(first_name__icontains=q)
            )
        dept = self.request.GET.get('department')
        if dept:
            qs = qs.filter(department_id=positive_int(dept, 'department'))
        role = choice(
            self.request.GET.get('role'),
            {
                User.ROLE_SUPERADMIN,
                User.ROLE_LEAD_AUDITOR,
                User.ROLE_AUDIT_ASSISTANT,
                User.ROLE_ORG_ADMIN,
                User.ROLE_COMPLIANCE_OFFICER,
                'hod', 'super', 'user',
            },
            'role', allow_blank=True,
        )
        if role == 'hod':
            qs = qs.filter(is_hod=True)
        elif role == 'super' or role == User.ROLE_SUPERADMIN:
            qs = qs.filter(Q(is_superuser=True) | Q(role=User.ROLE_SUPERADMIN))
        elif role == 'user':
            qs = qs.filter(is_hod=False, is_superuser=False)
        elif role in (
            User.ROLE_LEAD_AUDITOR,
            User.ROLE_AUDIT_ASSISTANT,
            User.ROLE_ORG_ADMIN,
            User.ROLE_COMPLIANCE_OFFICER,
        ):
            qs = qs.filter(role=role, is_superuser=False)
        return qs.order_by('username')

    def get_context_data(self, **kwargs):
        from .tenancy import get_accessible_organizations, resolve_user_active_organization

        ctx = super().get_context_data(**kwargs)
        user = self.request.user
        active_org = resolve_user_active_organization(
            user, organization=getattr(self.request, 'organization', None)
        )
        base = self._visible_base_users()
        if active_org is not None:
            ctx['departments'] = Department.objects.filter(organization=active_org).select_related('organization')
        elif getattr(user, 'is_auditor', False):
            ctx['departments'] = Department.objects.filter(
                organization__in=get_accessible_organizations(user)
            ).select_related('organization')
        elif user.is_superuser or user_has_org_read(user):
            ctx['departments'] = Department.objects.all().select_related('organization')
        elif getattr(user, 'department_id', None):
            ctx['departments'] = Department.objects.filter(pk=user.department_id).select_related('organization')
        else:
            ctx['departments'] = Department.objects.none()
        ctx['search_query'] = self.request.GET.get('q', '')
        ctx['selected_department'] = self.request.GET.get('department', '')
        ctx['selected_role'] = self.request.GET.get('role', '')
        ctx['total_count'] = base.count()
        ctx['hod_count'] = base.filter(is_hod=True).count()
        ctx['super_count'] = base.filter(is_superuser=True).count()
        ctx['lead_auditor_count'] = base.filter(role=User.ROLE_LEAD_AUDITOR, is_superuser=False).count()
        ctx['assistant_count'] = base.filter(role=User.ROLE_AUDIT_ASSISTANT, is_superuser=False).count()
        ctx['org_admin_count'] = base.filter(role=User.ROLE_ORG_ADMIN, is_superuser=False).count()
        ctx['officer_count'] = base.filter(role=User.ROLE_COMPLIANCE_OFFICER, is_superuser=False).count()
        return ctx


class UserCreateView(OrgAdminOrSuperuserMixin, CreateView):
    model = User
    form_class = CustomUserCreationForm
    template_name = 'core/user_form.html'
    success_url = reverse_lazy('core:users_list')

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs['user'] = self.request.user
        kwargs['organization'] = getattr(self.request, 'organization', None)
        return kwargs


class UserUpdateView(OrgAdminOrSuperuserMixin, UpdateView):
    model = User
    form_class = CustomUserChangeForm
    template_name = 'core/user_form.html'
    context_object_name = 'edited_user'
    success_url = reverse_lazy('core:users_list')

    def get_queryset(self):
        from .tenancy import organization_users_queryset, resolve_user_active_organization

        qs = real_users()
        active_org = resolve_user_active_organization(
            self.request.user, organization=getattr(self.request, 'organization', None)
        )
        if active_org is not None:
            qs = organization_users_queryset(active_org, qs)
        if not getattr(self.request.user, 'is_superadmin', False):
            qs = qs.filter(is_superuser=False).exclude(
                role__in=(User.ROLE_SUPERADMIN, User.ROLE_LEAD_AUDITOR, User.ROLE_AUDIT_ASSISTANT)
            )
        return qs

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs['user'] = self.request.user
        kwargs['organization'] = getattr(self.request, 'organization', None)
        return kwargs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        if getattr(self, 'object', None):
            from .models import UserMFA

            if 'password_form' not in ctx:
                from django.contrib.auth.forms import SetPasswordForm

                ctx['password_form'] = SetPasswordForm(self.object)
            ctx['target_mfa'] = UserMFA.objects.filter(
                user=self.object, enabled=True
            ).first()
        return ctx


class DepartmentListView(HODOrSuperuserMixin, ListView):
    model = Department
    template_name = 'core/departments_list.html'
    context_object_name = 'departments'

    def get_queryset(self):
        from .tenancy import get_accessible_organizations, resolve_user_active_organization

        qs = super().get_queryset()
        user = self.request.user
        active_org = resolve_user_active_organization(
            user, organization=getattr(self.request, 'organization', None)
        )
        if active_org is not None:
            return qs.filter(organization=active_org)
        if getattr(user, 'is_auditor', False):
            return qs.filter(organization__in=get_accessible_organizations(user))
        if user.is_superuser or user_has_org_read(user):
            return qs
        if getattr(user, 'department_id', None):
            return qs.filter(pk=user.department_id)
        return qs.none()

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        user = self.request.user
        rows = []
        for d in self.object_list:
            rows.append({
                'dept': d,
                'user_count': scope_queryset(real_users(d.users), user, field='department').count(),
                'asset_count': scope_queryset(d.assets.all(), user).count(),
                'risk_count': scope_queryset(d.risks.all(), user).count(),
                'control_count': scope_queryset(d.controls.all(), user).count(),
                'hod': real_users(d.users).filter(is_hod=True).first(),
            })
        ctx['rows'] = rows
        return ctx


class DepartmentCreateView(OrgAdminOrSuperuserMixin, CreateView):
    model = Department
    form_class = DepartmentForm
    template_name = 'core/department_form.html'
    success_url = reverse_lazy('core:departments_list')

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs['user'] = self.request.user
        kwargs['organization'] = getattr(self.request, 'organization', None)
        return kwargs

    def form_valid(self, form):
        from .tenancy import resolve_user_active_organization

        active_org = resolve_user_active_organization(
            self.request.user, organization=getattr(self.request, 'organization', None)
        )
        if active_org is not None and (not getattr(self.request.user, 'is_superadmin', False) or not form.instance.organization_id):
            form.instance.organization = active_org
        return super().form_valid(form)


class DepartmentUpdateView(OrgAdminOrSuperuserMixin, UpdateView):
    model = Department
    form_class = DepartmentForm
    template_name = 'core/department_form.html'
    success_url = reverse_lazy('core:departments_list')

    def get_queryset(self):
        from .tenancy import resolve_user_active_organization

        qs = super().get_queryset()
        active_org = resolve_user_active_organization(
            self.request.user, organization=getattr(self.request, 'organization', None)
        )
        if active_org is not None:
            return qs.filter(organization=active_org)
        if not getattr(self.request.user, 'is_superadmin', False):
            return qs.none()
        return qs

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs['user'] = self.request.user
        kwargs['organization'] = getattr(self.request, 'organization', None)
        return kwargs


class HelpView(LoginRequiredMixin, TemplateView):
    """In-product help: module map, roles, shortcuts and escalation paths."""
    template_name = 'core/help.html'


class RolesPermissionsView(HODOrSuperuserMixin, TemplateView):
    template_name = 'core/roles_permissions.html'

    def get_context_data(self, **kwargs):
        from .tenancy import (
            get_accessible_organizations,
            organization_user_ids,
            resolve_user_active_organization,
        )

        ctx = super().get_context_data(**kwargs)
        user = self.request.user
        active_org = resolve_user_active_organization(
            user, organization=getattr(self.request, 'organization', None)
        )
        if active_org is not None:
            all_users = real_users().filter(pk__in=organization_user_ids(active_org))
        elif getattr(user, 'is_auditor', False):
            ids = set()
            for org in get_accessible_organizations(user):
                ids |= organization_user_ids(org)
            all_users = real_users().filter(pk__in=ids) if ids else real_users().none()
        else:
            all_users = real_users()
        ctx['active_org_scoped'] = active_org
        ctx['rbac_roles'] = [
            {
                'code': User.ROLE_SUPERADMIN,
                'label': 'Superadmin',
                'badge_class': 'bg-danger',
                'user_count': all_users.filter(Q(is_superuser=True) | Q(role=User.ROLE_SUPERADMIN)).distinct().count(),
                'scope': 'Global (platform-wide, all organizations)',
                'permissions': [
                    'Platform Admin Panel, system configuration & GitHub release update checks',
                    'Provision, approve, suspend, and revoke sessions on Lead Auditor accounts',
                    'Global forensic Audit Logs & all client organizations (support access)',
                ],
                'restrictions': 'None (full system owner)',
            },
            {
                'code': User.ROLE_LEAD_AUDITOR,
                'label': 'Lead Auditor',
                'badge_class': 'bg-primary',
                'user_count': all_users.filter(role=User.ROLE_LEAD_AUDITOR, is_superuser=False).count(),
                'scope': 'Multi-Organization (all created or assigned client companies)',
                'permissions': [
                    'Client Portfolio Hub & workspace switching across client organizations',
                    'Onboard client companies, assign GRC frameworks & invite team members',
                    'Full audit/risk/control authority and final sign-off/approval',
                ],
                'restrictions': 'No access to Platform Admin, Global Audit Logs, or System Updates',
            },
            {
                'code': User.ROLE_AUDIT_ASSISTANT,
                'label': 'Audit Assistant',
                'badge_class': 'bg-info text-dark',
                'user_count': all_users.filter(role=User.ROLE_AUDIT_ASSISTANT, is_superuser=False).count(),
                'scope': 'Multi-Organization (assigned client companies only)',
                'permissions': [
                    'Switch between explicitly assigned client organizations',
                    'Preliminary evidence verification, review notes & draft findings',
                    'Submit audits and findings for Lead Auditor final review',
                ],
                'restrictions': 'Cannot create/delete orgs, invite users, delete frameworks/findings, or give final sign-off',
            },
            {
                'code': User.ROLE_ORG_ADMIN,
                'label': 'Organization Admin',
                'badge_class': 'bg-dark',
                'user_count': all_users.filter(role=User.ROLE_ORG_ADMIN, is_superuser=False).count(),
                'scope': 'Strictly Single-Organization (locked admin for 1 client company)',
                'permissions': [
                    'Create & manage users, departments, roles, and password/2FA resets for their organization',
                    'Manage company-specific Django Base & catalogs (Vendors, Asset/Risk/Policy Categories, Risk Appetite)',
                    'Full GRC operations inside their own organization (Assets, Vendors, Risks, Controls, Incidents, Audits)',
                ],
                'restrictions': 'Zero cross-org visibility; cannot switch orgs, view Global Logs/Platform Admin, or manage Auditors/Superadmins',
            },
            {
                'code': User.ROLE_COMPLIANCE_OFFICER,
                'label': 'Compliance Officer',
                'badge_class': 'bg-secondary',
                'user_count': all_users.filter(role=User.ROLE_COMPLIANCE_OFFICER, is_superuser=False).count(),
                'scope': 'Strictly Single-Organization (locked to 1 assigned company)',
                'permissions': [
                    'Direct Client Compliance Portal landing (bypasses multi-company hub)',
                    'Upload evidence, submit policies, mark tasks ready for review & reply to comments',
                ],
                'restrictions': 'Zero cross-org visibility; cannot switch orgs, alter scoring, delete findings, or self-approve',
            },
        ]

        groups = Group.objects.all().prefetch_related('permissions')
        rows = []
        for g in groups:
            perms = list(g.permissions.all())
            by_app = {}
            for p in perms:
                app = p.content_type.app_label
                by_app.setdefault(app, []).append(p)
            if g.name.strip().lower() in ('superuser', 'superusers', 'superadmin', 'superadmins'):
                user_count = all_users.filter(Q(groups=g) | Q(is_superuser=True)).distinct().count()
            else:
                user_count = all_users.filter(groups=g).distinct().count()
            rows.append({
                'group': g,
                'user_count': user_count,
                'perm_count': len(perms),
                'by_app': by_app,
            })
        ctx['rows'] = rows
        ctx['total_groups'] = groups.count()
        return ctx


# ============================================================
# EXECUTIVE PDF REPORT
# ============================================================

from core.executive_report import build_executive_report as _build_exec7  # noqa: E402
from core.reports import render_pdf as _render_pdf7  # noqa: E402


class ExecutiveReportView(LoginRequiredMixin, TemplateView):
    """Full narrative PDF report."""
    template_name = 'reports/executive_report.html'

    def get(self, request, *args, **kwargs):
        ctx = _build_exec7(request.user)
        filename = f'grcnexus_executive_report_{timezone.now().strftime("%Y%m%d_%H%M")}.pdf'
        return _render_pdf7(request, self.template_name, ctx, filename)


def csrf_failure(request, reason=''):
    """Friendly CSRF failure page (never expose the raw reason to the user)."""
    return render(request, '403.html', {
        'message': (
            'Your security token was missing or expired. Reload the page and '
            'try again; if the problem persists, sign out and back in.'
        ),
        'request_path': request.path,
    }, status=403)
