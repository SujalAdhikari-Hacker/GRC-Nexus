from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.shortcuts import get_object_or_404
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.views.generic import CreateView, DeleteView, DetailView, ListView, UpdateView

from core.correlation import get_full_vendor_context
from core.input_validation import choice, integer, search_query
from core.mixins import (
    ChangeScopedMixin,
    CsvExportMixin,
    DepartmentCreateMixin,
    DepartmentPinnedMixin,
    DepartmentScopedMixin,
    HODOrSuperuserMixin,
    exclude_anonymous_user_from_form,
    scope_queryset,
    user_can_change,
    writable_queryset,
)

from .forms import VendorAssessmentForm, VendorForm
from .models import Vendor, VendorAssessment


# ============================================================
# VENDOR
# ============================================================

class VendorListView(DepartmentScopedMixin, CsvExportMixin, ListView):
    model = Vendor
    template_name = 'vendors/vendor_list.html'
    context_object_name = 'vendors'
    paginate_by = 20

    csv_filename = 'vendors.csv'
    csv_fields = [
        ('Vendor ID', 'vendor_id'),
        ('Name', 'name'),
        ('Service', 'get_service_display'),
        ('Criticality', 'get_tier_display'),
        ('Data Sensitivity', 'get_data_sensitivity_display'),
        ('Status', 'get_status_display'),
        ('Owner Dept', lambda v: v.owner_dept.name),
        ('Owner', lambda v: v.owner_user.username if v.owner_user else ''),
        ('Contact Name', 'contact_name'),
        ('Contact Email', 'contact_email'),
        ('Latest Score', lambda v: v.latest_score if v.latest_score is not None else ''),
        ('Assurance', lambda v: f'{v.scorecard.score} ({v.scorecard.band_label})'),
        ('Assets', lambda v: v.provides_assets.count()),
        ('Contract Renewal', lambda v: v.contract_renewal_date or ''),
    ]

    def get_queryset(self):
        qs = super().get_queryset().select_related('owner_dept', 'owner_user')
        qs = qs.prefetch_related('assessments')
        q = search_query(self.request.GET.get('q', ''))
        if q:
            qs = qs.filter(
                Q(vendor_id__icontains=q) | Q(name__icontains=q)
                | Q(description__icontains=q) | Q(contact_name__icontains=q)
            )
        service = choice(
            self.request.GET.get('service'),
            {value for value, _label in Vendor.SERVICE_CHOICES},
            'service', allow_blank=True,
        )
        if service:
            qs = qs.filter(service=service)
        # Vendor tiers are stored as integers (1-3), not strings.
        tier = integer(
            self.request.GET.get('tier'), 'tier',
            minimum=1, maximum=3, default=0,
        )
        if tier:
            qs = qs.filter(tier=tier)
        status = choice(
            self.request.GET.get('status'),
            {value for value, _label in Vendor.STATUS_CHOICES},
            'status', allow_blank=True,
        )
        if status:
            qs = qs.filter(status=status)
        return qs.order_by('vendor_id')

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['services'] = Vendor.SERVICE_CHOICES
        ctx['tiers'] = Vendor.TIER_CHOICES
        ctx['statuses'] = Vendor.STATUS_CHOICES
        ctx['search_query'] = self.request.GET.get('q', '')
        ctx['selected_service'] = self.request.GET.get('service', '')
        ctx['selected_tier'] = self.request.GET.get('tier', '')
        ctx['selected_status'] = self.request.GET.get('status', '')

        base = super().get_queryset()
        ctx['total_count'] = base.count()
        ctx['active_count'] = base.filter(status='active').count()
        ctx['critical_count'] = base.filter(tier=1).count()
        return ctx


class VendorDetailView(DepartmentScopedMixin, DetailView):
    model = Vendor
    template_name = 'vendors/vendor_detail.html'
    context_object_name = 'vendor'

    def get_queryset(self):
        return super().get_queryset().prefetch_related('assessments')

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx.update(get_full_vendor_context(self.object))
        ctx['scorecard'] = self.object.scorecard
        ctx['now_date'] = timezone.localdate()
        return ctx


class VendorCreateView(DepartmentCreateMixin, DepartmentScopedMixin, CreateView):
    model = Vendor
    form_class = VendorForm
    template_name = 'vendors/vendor_form.html'

    def get_initial(self):
        initial = super().get_initial()
        if self.request.user.department_id:
            initial['owner_dept'] = self.request.user.department
        return initial

    def get_success_url(self):
        return reverse_lazy('vendors:detail', kwargs={'pk': self.object.pk})

    def form_valid(self, form):
        form.instance.created_by = self.request.user
        form.instance.updated_by = self.request.user
        response = super().form_valid(form)
        messages.success(self.request, f'Vendor {self.object.vendor_id} created.')
        return response


class VendorUpdateView(DepartmentPinnedMixin, ChangeScopedMixin, UpdateView):
    model = Vendor
    form_class = VendorForm
    template_name = 'vendors/vendor_form.html'

    def get_success_url(self):
        return reverse_lazy('vendors:detail', kwargs={'pk': self.object.pk})

    def form_valid(self, form):
        form.instance.updated_by = self.request.user
        response = super().form_valid(form)
        messages.success(self.request, f'Vendor {self.object.vendor_id} updated.')
        return response


class VendorDeleteView(HODOrSuperuserMixin, ChangeScopedMixin, DeleteView):
    model = Vendor
    template_name = 'core/confirm_delete.html'
    success_url = reverse_lazy('vendors:list')

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['object_verbose_name'] = 'vendor'
        ctx['cancel_url'] = reverse('vendors:detail', kwargs={'pk': self.object.pk})
        ctx['related_warning'] = (
            'Deleting this vendor also removes all associated vendor risk assessments.'
        )
        return ctx

    def form_valid(self, form):
        vid = self.object.vendor_id
        response = super().form_valid(form)
        messages.success(self.request, f'Vendor {vid} deleted.')
        return response


# ============================================================
# VENDOR ASSESSMENT
# ============================================================

class VendorAssessmentListView(DepartmentScopedMixin, CsvExportMixin, ListView):
    model = VendorAssessment
    template_name = 'vendors/assessment_list.html'
    context_object_name = 'assessments'
    paginate_by = 25
    department_field = 'vendor__owner_dept'

    csv_filename = 'vendor_assessments.csv'
    csv_fields = [
        ('Assessment ID', 'assessment_id'),
        ('Vendor', lambda a: a.vendor.name),
        ('Vendor Tier', 'get_vendor_tier_display'),
        ('Security', 'security_score'),
        ('Compliance', 'compliance_score'),
        ('Financial', 'financial_score'),
        ('Reputation', 'reputation_score'),
        ('Operational', 'operational_score'),
        ('Total Score', 'overall_score'),
        ('Rating', 'get_overall_risk_rating_display'),
        ('Assessor', lambda a: a.assessor.username if a.assessor else ''),
        ('Assessment Date', 'assessment_date'),
        ('Next Assessment', lambda a: a.next_assessment_date or ''),
    ]

    def get_queryset(self):
        qs = super().get_queryset().select_related('vendor', 'assessor')
        q = search_query(self.request.GET.get('q', ''))
        if q:
            qs = qs.filter(Q(vendor__name__icontains=q) | Q(key_findings__icontains=q))
        status = choice(
            self.request.GET.get('status'),
            {value for value, _label in VendorAssessment.STATUS_CHOICES},
            'status', allow_blank=True,
        )
        if status:
            qs = qs.filter(status=status)
        return qs.order_by('-assessment_date')

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['statuses'] = VendorAssessment.STATUS_CHOICES
        ctx['search_query'] = self.request.GET.get('q', '')
        ctx['selected_status'] = self.request.GET.get('status', '')

        base = super().get_queryset()
        ctx['total_count'] = base.count()
        ctx['high_risk_count'] = base.filter(overall_risk_rating__in=['high', 'critical']).count()
        ctx['pending_count'] = base.filter(status='pending').count()
        ctx['now_date'] = timezone.localdate()
        ctx['overdue_count'] = base.filter(next_assessment_date__lt=timezone.localdate()).count()
        return ctx


class VendorAssessmentCreateView(LoginRequiredMixin, CreateView):
    model = VendorAssessment
    form_class = VendorAssessmentForm
    template_name = 'vendors/assessment_form.html'

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        self.vendor = None
        vendor_pk = kwargs.get('vendor_pk')
        if vendor_pk:
            self.vendor = get_object_or_404(Vendor, pk=vendor_pk)
            if not user_can_change(request.user, self.vendor):
                raise PermissionDenied
        return super().dispatch(request, *args, **kwargs)

    def get_initial(self):
        initial = super().get_initial()
        initial['assessment_date'] = timezone.localdate()
        if self.vendor:
            initial['vendor'] = self.vendor
            initial['vendor_tier'] = self.vendor.tier
        return initial

    def get_form(self, form_class=None):
        form = super().get_form(form_class)
        user = self.request.user
        active_org = getattr(self.request, 'organization', None)
        if active_org is not None or not user.is_superuser:
            form.fields['vendor'].queryset = writable_queryset(
                Vendor.objects.all(), user, organization=active_org
            )
        if self.vendor:
            form.fields['vendor'].initial = self.vendor
            form.fields['vendor'].disabled = True
        return exclude_anonymous_user_from_form(form, user=user, organization=active_org)

    def form_valid(self, form):
        if self.vendor:
            form.instance.vendor = self.vendor
        if not user_can_change(self.request.user, form.instance.vendor):
            raise PermissionDenied
        form.instance.assessor = self.request.user
        form.instance.created_by = self.request.user
        form.instance.updated_by = self.request.user
        response = super().form_valid(form)
        messages.success(self.request, f'Vendor assessment {self.object.assessment_id} created.')
        return response

    def get_success_url(self):
        return reverse_lazy('vendors:assessment_detail', kwargs={'pk': self.object.pk})

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['vendor'] = self.vendor or (self.object.vendor if self.object else None)
        return ctx


class VendorAssessmentUpdateView(DepartmentPinnedMixin, ChangeScopedMixin, UpdateView):
    model = VendorAssessment
    form_class = VendorAssessmentForm
    template_name = 'vendors/assessment_form.html'
    department_field = 'vendor__owner_dept'

    def form_valid(self, form):
        form.instance.updated_by = self.request.user
        response = super().form_valid(form)
        messages.success(self.request, f'Vendor assessment {self.object.assessment_id} updated.')
        return response

    def get_success_url(self):
        return reverse_lazy('vendors:assessment_detail', kwargs={'pk': self.object.pk})

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['vendor'] = self.object.vendor
        return ctx


class VendorAssessmentDetailView(DepartmentScopedMixin, DetailView):
    model = VendorAssessment
    template_name = 'vendors/assessment_detail.html'
    context_object_name = 'assessment'
    department_field = 'vendor__owner_dept'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        a = self.object
        ctx['vendor'] = a.vendor
        ctx['dimensions'] = [
            {'label': 'Security',     'value': a.security_score,     'max': 20},
            {'label': 'Compliance',   'value': a.compliance_score,   'max': 20},
            {'label': 'Financial',    'value': a.financial_score,    'max': 20},
            {'label': 'Reputation',   'value': a.reputation_score,   'max': 20},
            {'label': 'Operational',  'value': a.operational_score,  'max': 20},
        ]
        ctx['now_date'] = timezone.localdate()
        return ctx


class VendorAssessmentDeleteView(HODOrSuperuserMixin, ChangeScopedMixin, DeleteView):
    model = VendorAssessment
    template_name = 'core/confirm_delete.html'
    department_field = 'vendor__owner_dept'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['object_verbose_name'] = 'vendor assessment'
        ctx['cancel_url'] = reverse('vendors:assessment_detail', kwargs={'pk': self.object.pk})
        return ctx

    def get_success_url(self):
        return reverse('vendors:detail', kwargs={'pk': self.object.vendor_id})

    def form_valid(self, form):
        aid = self.object.assessment_id
        response = super().form_valid(form)
        messages.success(self.request, f'Vendor assessment {aid} deleted.')
        return response
