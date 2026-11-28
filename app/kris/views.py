from datetime import date
from decimal import Decimal, InvalidOperation

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.views.decorators.http import require_POST
from django.views.generic import CreateView, DeleteView, DetailView, ListView, UpdateView

from core.input_validation import choice, search_query
from core.mixins import (
    ChangeScopedMixin,
    CsvExportMixin,
    DepartmentCreateMixin,
    DepartmentPinnedMixin,
    DepartmentScopedMixin,
    HODOrSuperuserMixin,
    SavedViewsMixin,
    scope_queryset,
    user_can_change,
)
from .models import KRI, KRIReading


class KRIListView(CsvExportMixin, SavedViewsMixin, DepartmentScopedMixin, ListView):
    model = KRI
    template_name = 'kris/kri_list.html'
    context_object_name = 'kris'
    paginate_by = 25
    department_field = 'owner_dept'

    csv_filename = 'key_risk_indicators.csv'
    csv_fields = [
        ('KRI', 'name'),
        ('Category', 'get_category_display'),
        ('Type', 'get_kri_type_display'),
        ('Current', 'current_value'),
        ('Unit', 'unit'),
        ('Amber threshold', 'amber_threshold'),
        ('Red threshold', 'red_threshold'),
        ('Trend', 'get_trend_display'),
        ('RAG', 'rag_status'),
        ('Owner dept', lambda k: k.owner_dept.name if k.owner_dept else ''),
    ]

    def get_queryset(self):
        qs = super().get_queryset().select_related('owner_dept', 'owner_user')
        q = search_query(self.request.GET.get('q', ''))
        if q:
            qs = qs.filter(Q(name__icontains=q) | Q(description__icontains=q))
        cat = choice(
            self.request.GET.get('category'),
            {value for value, _label in KRI.CATEGORY_CHOICES},
            'category', allow_blank=True,
        )
        if cat:
            qs = qs.filter(category=cat)
        trend = choice(
            self.request.GET.get('trend'),
            {value for value, _label in KRI.TREND_CHOICES},
            'trend', allow_blank=True,
        )
        if trend:
            qs = qs.filter(trend=trend)
        return qs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        # DepartmentScopedMixin already scoped this queryset.
        base = super().get_queryset()

        # Compute RAG counts by iterating (property is Python-side)
        all_kris = list(base)
        ctx['rag_counts'] = {
            'green': sum(1 for k in all_kris if k.rag_status == 'green'),
            'amber': sum(1 for k in all_kris if k.rag_status == 'amber'),
            'red':   sum(1 for k in all_kris if k.rag_status == 'red'),
        }
        ctx['total_count'] = len(all_kris)

        ctx['categories'] = KRI.CATEGORY_CHOICES
        ctx['trends'] = KRI.TREND_CHOICES
        ctx['search_query'] = self.request.GET.get('q', '')
        ctx['selected_category'] = self.request.GET.get('category', '')
        ctx['selected_trend'] = self.request.GET.get('trend', '')
        return ctx


class KRIDetailView(DepartmentScopedMixin, DetailView):
    model = KRI
    template_name = 'kris/kri_detail.html'
    context_object_name = 'kri'
    department_field = 'owner_dept'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['readings'] = self.object.readings.order_by('reading_date')[:30]
        ctx['today_iso'] = timezone.localdate().isoformat()
        return ctx


@login_required
@require_POST
def record_kri_reading(request, pk):
    """Record a timestamped KRI reading in-app and update current_value/trend."""
    kri = get_object_or_404(scope_queryset(KRI.objects.all(), request.user), pk=pk)
    if not user_can_change(request.user, kri):
        raise PermissionDenied

    raw_value = (request.POST.get('value') or '').strip()
    try:
        value = Decimal(raw_value)
    except (InvalidOperation, ValueError):
        messages.error(request, 'Enter a valid numeric reading value.')
        return redirect('kris:detail', pk=kri.pk)

    raw_date = (request.POST.get('reading_date') or '').strip()
    if raw_date:
        try:
            reading_date = date.fromisoformat(raw_date)
        except ValueError:
            messages.error(request, 'Enter a valid reading date (YYYY-MM-DD).')
            return redirect('kris:detail', pk=kri.pk)
    else:
        reading_date = timezone.localdate()

    notes = (request.POST.get('notes') or '').strip()[:2000]
    KRIReading.objects.create(
        kri=kri,
        reading_date=reading_date,
        value=value,
        notes=notes,
        recorded_by=request.user,
    )

    latest = list(kri.readings.order_by('-reading_date', '-id')[:2])
    if latest:
        kri.current_value = latest[0].value
        if len(latest) >= 2:
            if latest[0].value > latest[1].value:
                kri.trend = 'increasing'
            elif latest[0].value < latest[1].value:
                kri.trend = 'decreasing'
            else:
                kri.trend = 'stable'
    kri.updated_by = request.user
    kri.save(update_fields=['current_value', 'trend', 'updated_by', 'updated_at'])

    messages.success(request, f'Recorded reading {value} for {kri.name}.')
    return redirect('kris:detail', pk=kri.pk)


class KRICreateView(DepartmentCreateMixin, DepartmentScopedMixin, CreateView):
    model = KRI
    template_name = 'kris/kri_form.html'
    fields = [
        'name', 'description', 'category', 'kri_type',
        'current_value', 'unit', 'direction',
        'amber_threshold', 'red_threshold',
        'frequency', 'trend', 'owner_dept', 'owner_user',
        'linked_risks', 'linked_appetites',
    ]
    success_url = reverse_lazy('kris:list')
    department_field = 'owner_dept'

    def get_initial(self):
        initial = super().get_initial()
        user = self.request.user
        if not user.is_superuser and user.department_id:
            initial['owner_dept'] = user.department
        return initial


class KRIUpdateView(DepartmentPinnedMixin, ChangeScopedMixin, UpdateView):
    model = KRI
    template_name = 'kris/kri_form.html'
    fields = [
        'name', 'description', 'category', 'kri_type',
        'current_value', 'unit', 'direction',
        'amber_threshold', 'red_threshold',
        'frequency', 'trend', 'owner_dept', 'owner_user',
        'linked_risks', 'linked_appetites',
    ]
    success_url = reverse_lazy('kris:list')
    department_field = 'owner_dept'


class KRIDeleteView(HODOrSuperuserMixin, ChangeScopedMixin, DeleteView):
    model = KRI
    template_name = 'core/confirm_delete.html'
    success_url = reverse_lazy('kris:list')
    department_field = 'owner_dept'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['object_verbose_name'] = 'KRI'
        ctx['cancel_url'] = reverse('kris:detail', kwargs={'pk': self.object.pk})
        return ctx

    def form_valid(self, form):
        name = self.object.name
        response = super().form_valid(form)
        messages.success(self.request, f'KRI "{name}" deleted.')
        return response
