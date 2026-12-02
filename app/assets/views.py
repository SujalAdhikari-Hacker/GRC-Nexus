from collections import defaultdict
from datetime import timedelta

from django.contrib import messages
from django.db.models import Q
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.views.generic import CreateView, DeleteView, DetailView, ListView, TemplateView, UpdateView

from core.correlation import get_full_asset_context, get_policies_for_asset
from core.input_validation import choice, search_query, text
from core.mixins import (
    ChangeScopedMixin,
    BulkActionsMixin,
    CsvExportMixin,
    DepartmentCreateMixin,
    DepartmentPinnedMixin,
    DepartmentScopedMixin,
    HODOrSuperuserMixin,
    SavedViewsMixin,
    scope_queryset,
)
from core.reports import ReportMixin

from .forms import AssetForm
from .models import (
    CONTINUITY_CRITICALITY_MIN,
    CONTINUITY_TEST_VALID_DAYS,
    Asset,
    AssetCategory,
)


# ============================================================
# ASSET CREATE / UPDATE
# ============================================================

class AssetCreateView(DepartmentCreateMixin, DepartmentScopedMixin, CreateView):
    model = Asset
    form_class = AssetForm
    template_name = 'assets/asset_form.html'

    def get_initial(self):
        initial = super().get_initial()
        if self.request.user.department_id:
            initial['owner_dept'] = self.request.user.department
        return initial

    def get_success_url(self):
        return reverse_lazy('assets:detail', kwargs={'pk': self.object.pk})

    def form_valid(self, form):
        form.instance.created_by = self.request.user
        form.instance.updated_by = self.request.user
        response = super().form_valid(form)
        messages.success(self.request, f'Asset {self.object.asset_id} created.')
        return response


class AssetUpdateView(DepartmentPinnedMixin, ChangeScopedMixin, UpdateView):
    model = Asset
    form_class = AssetForm
    template_name = 'assets/asset_form.html'

    def get_success_url(self):
        return reverse_lazy('assets:detail', kwargs={'pk': self.object.pk})

    def form_valid(self, form):
        form.instance.updated_by = self.request.user
        response = super().form_valid(form)
        messages.success(self.request, f'Asset {self.object.asset_id} updated.')
        return response


class AssetDeleteView(HODOrSuperuserMixin, ChangeScopedMixin, DeleteView):
    """Delete an asset (HOD or superuser). Cascade-linked records follow the
    model's FK rules; the confirmation page warns before committing."""
    model = Asset
    template_name = 'core/confirm_delete.html'
    success_url = reverse_lazy('assets:list')

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['object_verbose_name'] = 'asset'
        ctx['cancel_url'] = reverse_lazy('assets:detail', kwargs={'pk': self.object.pk})
        related = self.object.risks.count()
        if related:
            ctx['related_warning'] = (
                f'{related} risk(s) are linked to this asset. They will keep '
                'existing but the link is removed.'
            )
        return ctx

    def form_valid(self, form):
        label = self.object.asset_id
        response = super().form_valid(form)
        messages.success(self.request, f'Asset {label} deleted.')
        return response


class AssetListView(BulkActionsMixin, SavedViewsMixin, ReportMixin, DepartmentScopedMixin, CsvExportMixin, ListView):
    model = Asset
    template_name = 'assets/asset_list.html'
    context_object_name = 'assets'
    paginate_by = 20

    bulk_actions = {
        'set_classification': {
            'label': 'Set classification',
            'field': 'classification',
            'choices': Asset.CLASSIFICATION_CHOICES,
        },
        'set_environment': {
            'label': 'Set environment',
            'field': 'environment',
            'choices': Asset.ENVIRONMENT_CHOICES,
        },
    }

    report_title = 'Asset Inventory'
    report_filename_base = 'asset_inventory'
    pdf_template = 'reports/asset_inventory_pdf.html'

    csv_filename = 'assets.csv'
    csv_fields = [
        ('Asset ID', 'asset_id'),
        ('Name', 'name'),
        ('Type', 'get_asset_type_display'),
        ('Hosting', 'get_hosting_display'),
        ('Vendor', lambda a: a.vendor.name if a.vendor else ''),
        ('Classification', 'get_classification_display'),
        ('Owner Dept', lambda a: a.owner_dept.name if a.owner_dept else ''),
        ('Owner User', lambda a: a.owner_user.username if a.owner_user else ''),
        ('Hostname', 'hostname'),
        ('IP Address', 'ip_address'),
        ('FQDN', 'fqdn'),
        ('Cloud Provider', 'get_cloud_provider_display'),
        ('Cloud Region', 'cloud_region'),
        ('Location', 'location'),
        ('OS Family', 'get_os_family_display'),
        ('OS Version', 'os_version'),
        ('Environment', 'get_environment_display'),
        ('Criticality', 'get_criticality_display'),
        ('CIA Avg', 'cia_score'),
        ('RTO hours', lambda a: a.rto_hours if a.rto_hours is not None else ''),
        ('RPO hours', lambda a: a.rpo_hours if a.rpo_hours is not None else ''),
        ('MTPD hours', lambda a: a.mtpd_hours if a.mtpd_hours is not None else ''),
        ('BCP', lambda a: a.bcp_policy.code if a.bcp_policy else ''),
        ('DRP', lambda a: a.drp_policy.code if a.drp_policy else ''),
        ('Last continuity test', lambda a: a.last_continuity_test or ''),
        ('Continuity gaps', lambda a: '; '.join(a.continuity_gaps)),
        ('Description', 'description'),
        ('Created', lambda a: a.created_at.strftime('%Y-%m-%d')),
    ]

    def get_queryset(self):
        qs = super().get_queryset().select_related(
            'owner_dept', 'vendor', 'owner_user', 'bcp_policy', 'drp_policy',
        )
        q = search_query(self.request.GET.get('q', ''))
        if q:
            qs = qs.filter(
                Q(asset_id__icontains=q) | Q(name__icontains=q) | Q(description__icontains=q)
            )
        atype = choice(
            self.request.GET.get('type'),
            {value for value, _label in Asset.ASSET_TYPE_CHOICES},
            'type', allow_blank=True,
        )
        if atype:
            qs = qs.filter(asset_type=atype)
        classification = choice(
            self.request.GET.get('classification'),
            {value for value, _label in Asset.CLASSIFICATION_CHOICES},
            'classification', allow_blank=True,
        )
        if classification:
            qs = qs.filter(classification=classification)
        environment = choice(
            self.request.GET.get('environment'),
            {value for value, _label in Asset.ENVIRONMENT_CHOICES},
            'environment', allow_blank=True,
        )
        if environment:
            qs = qs.filter(environment=environment)
        cloud = text(
            self.request.GET.get('cloud', ''), 'cloud', 100,
            allow_blank=True, strip=True,
        )
        if cloud:
            qs = qs.filter(cloud_provider=cloud)
        os_family = text(
            self.request.GET.get('os', ''), 'os', 100,
            allow_blank=True, strip=True,
        )
        if os_family:
            qs = qs.filter(os_family=os_family)
        return qs.order_by('asset_id')

    def build_rows(self):
        headers = ['Asset ID', 'Name', 'Type', 'Hosting', 'Classification', 'Criticality',
                   'Owner Dept', 'Hostname', 'IP Address', 'Environment', 'Cloud', 'OS', 'Created']
        rows = []
        for a in self.get_queryset():
            rows.append([
                a.asset_id,
                a.name,
                a.get_asset_type_display(),
                a.get_hosting_display(),
                a.get_classification_display(),
                a.get_criticality_display(),
                a.owner_dept.name if a.owner_dept else '',
                a.hostname or '',
                a.ip_address or '',
                a.get_environment_display(),
                a.get_cloud_provider_display(),
                f'{a.get_os_family_display()} {a.os_version or ""}'.strip(),
                a.created_at.strftime('%Y-%m-%d'),
            ])
        return headers, rows

    def build_pdf_context(self):
        qs = list(
            self.get_queryset().select_related('owner_dept', 'bcp_policy', 'drp_policy')
        )
        bia_gap_count = sum(1 for a in qs if a.continuity_gaps)
        return {
            'assets': qs,
            'total': len(qs),
            'critical_count': sum(1 for a in qs if a.criticality in (3, 4)),
            'bia_ready_count': len(qs) - bia_gap_count,
            'bia_gap_count': bia_gap_count,
        }

    def get_context_data(self, **kwargs):
        from core.tenancy import org_scoped_category_queryset, resolve_user_active_organization

        ctx = super().get_context_data(**kwargs)
        active_org = resolve_user_active_organization(
            self.request.user, organization=getattr(self.request, 'organization', None)
        )
        ctx['categories'] = org_scoped_category_queryset(AssetCategory, active_org)
        ctx['search_query'] = self.request.GET.get('q', '')
        ctx['selected_type'] = self.request.GET.get('type', '')
        ctx['selected_classification'] = self.request.GET.get('classification', '')
        ctx['selected_environment'] = self.request.GET.get('environment', '')
        ctx['selected_cloud'] = self.request.GET.get('cloud', '')
        ctx['selected_os'] = self.request.GET.get('os', '')
        return ctx


class AssetDetailView(DepartmentScopedMixin, DetailView):
    model = Asset
    template_name = 'assets/asset_detail.html'
    context_object_name = 'asset'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx.update(get_full_asset_context(self.object))
        return ctx


class AssetClassificationView(DepartmentScopedMixin, TemplateView):
    template_name = 'assets/asset_classification.html'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        qs = scope_queryset(
            Asset.objects.filter(is_active=True).select_related('owner_dept', 'vendor'),
            self.request.user,
        )

        buckets = []
        for code, label in Asset.CLASSIFICATION_CHOICES:
            items = qs.filter(classification=code).order_by('asset_id')
            buckets.append({
                'code': code,
                'label': label,
                'count': items.count(),
                'assets': items,
            })

        ctx['buckets'] = buckets
        ctx['total'] = qs.count()
        return ctx


class AssetOwnersView(DepartmentScopedMixin, TemplateView):
    template_name = 'assets/asset_owners.html'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        qs = scope_queryset(
            Asset.objects.filter(is_active=True).select_related('owner_dept', 'owner_user', 'vendor'),
            self.request.user,
        )

        mode = choice(
            self.request.GET.get('view'), {'department', 'user'}, 'view',
            default='department',
        )
        ctx['mode'] = mode

        groups = defaultdict(list)
        if mode == 'user':
            for a in qs:
                key = a.owner_user.username if a.owner_user else 'Unassigned'
                groups[key].append(a)
        else:
            for a in qs:
                groups[a.owner_dept.name].append(a)

        ctx['groups'] = [
            {'label': k, 'assets': v, 'count': len(v)}
            for k, v in sorted(groups.items())
        ]
        ctx['total'] = qs.count()
        return ctx


class AssetContinuityGapsView(DepartmentScopedMixin, TemplateView):
    template_name = 'assets/continuity_gaps.html'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        qs = scope_queryset(
            Asset.objects.filter(
                is_active=True, criticality__gte=CONTINUITY_CRITICALITY_MIN,
            ).select_related('owner_dept', 'bcp_policy', 'drp_policy'),
            self.request.user,
        ).order_by('-criticality', 'asset_id')

        rows = [{'asset': a, 'gaps': a.continuity_gaps} for a in qs]
        gaps = [row for row in rows if row['gaps']]
        stale_before = timezone.localdate() - timedelta(days=CONTINUITY_TEST_VALID_DAYS)

        ctx['rows'] = gaps
        ctx['scoped_total'] = len(rows)
        ctx['gap_total'] = len(gaps)
        ctx['bia_missing'] = qs.filter(
            Q(rto_hours__isnull=True)
            | Q(rpo_hours__isnull=True)
            | Q(mtpd_hours__isnull=True)
        ).count()
        ctx['bcp_missing'] = qs.filter(bcp_policy__isnull=True).count()
        ctx['drp_missing'] = qs.filter(drp_policy__isnull=True).count()
        ctx['test_stale'] = qs.filter(
            Q(last_continuity_test__isnull=True)
            | Q(last_continuity_test__lt=stale_before)
        ).count()
        return ctx


class AssetExplorerPickerView(DepartmentScopedMixin, ListView):
    model = Asset
    template_name = 'assets/explorer_picker.html'
    context_object_name = 'assets'
    paginate_by = 40

    def get_queryset(self):
        qs = super().get_queryset().filter(is_active=True).select_related('owner_dept')
        q = search_query(self.request.GET.get('q', ''))
        if q:
            qs = qs.filter(Q(asset_id__icontains=q) | Q(name__icontains=q))
        cloud = text(
            self.request.GET.get('cloud', ''), 'cloud', 100,
            allow_blank=True, strip=True,
        )
        if cloud:
            qs = qs.filter(cloud_provider=cloud)
        os_family = text(
            self.request.GET.get('os', ''), 'os', 100,
            allow_blank=True, strip=True,
        )
        if os_family:
            qs = qs.filter(os_family=os_family)
        return qs.order_by('asset_id')

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['search_query'] = self.request.GET.get('q', '')
        return ctx


class AssetExplorerView(DepartmentScopedMixin, DetailView):
    model = Asset
    template_name = 'assets/explorer.html'
    context_object_name = 'asset'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        asset = self.object

        nodes = []
        edges = []
        seen = set()

        def add_node(node_id, label, group, url=None, title=None, size=20):
            if node_id in seen:
                return
            seen.add(node_id)
            nodes.append({
                'id': node_id,
                'label': label,
                'group': group,
                'url': url or '#',
                'title': title or label,
                'size': size,
            })

        def add_edge(a, b, label='', dashes=False):
            edges.append({'from': a, 'to': b, 'label': label, 'dashes': dashes})

        add_node(
            f'asset-{asset.pk}',
            f'{asset.asset_id}\n{asset.name}',
            'asset',
            url=reverse('assets:detail', args=[asset.pk]),
            title=f'{asset.asset_id} — {asset.name}',
            size=40,
        )

        for v in asset.vendors.all():
            nid = f'vendor-{v.pk}'
            add_node(nid, v.name, 'vendor', url=reverse('vendors:detail', args=[v.pk]), size=26)
            add_edge(f'asset-{asset.pk}', nid, 'supplied by')

        for r in asset.risks.all():
            nid = f'risk-{r.pk}'
            prefix = '! ' if r.appetite_breached else ''
            add_node(
                nid,
                f'{prefix}{r.title[:28]}',
                'risk',
                url=reverse('risks:detail', args=[r.pk]),
                title=f'Residual {r.residual_score} · {"BREACH" if r.appetite_breached else "in appetite"}',
                size=22,
            )
            add_edge(f'asset-{asset.pk}', nid, 'affects')

            for c in r.controls.all():
                cid = f'control-{c.pk}'
                add_node(
                    cid, c.code, 'control',
                    url=reverse('controls:detail', args=[c.pk]),
                    title=f'{c.code} — {c.name}',
                    size=18,
                )
                add_edge(nid, cid, 'mitigated by')

                for fc in c.framework_controls.all():
                    fcid = f'fc-{fc.pk}'
                    add_node(
                        fcid,
                        f'{fc.framework.name}\n{fc.code}',
                        'framework',
                        url=reverse('frameworks:detail', args=[fc.framework.pk]),
                        title=f'{fc.framework.name} {fc.code} — {fc.title}',
                        size=14,
                    )
                    add_edge(cid, fcid, 'satisfies', dashes=True)

        for p in get_policies_for_asset(asset):
            nid = f'policy-{p.pk}'
            add_node(
                nid, p.code, 'policy',
                url=reverse('policies:detail', args=[p.pk]),
                title=p.title, size=18,
            )
            add_edge(f'asset-{asset.pk}', nid, 'governed by', dashes=True)

        for f in asset.findings.all():
            nid = f'finding-{f.pk}'
            label = f.vulnerability.cve_id or f.vulnerability.title[:18]
            add_node(
                nid, label, 'finding',
                url=reverse('vulnerabilities:finding_detail', args=[f.pk]),
                title=f'CVSS {f.vulnerability.cvss_score} · composite {f.composite_score}',
                size=16,
            )
            add_edge(f'asset-{asset.pk}', nid, 'has vuln', dashes=True)

        ctx['graph_nodes'] = nodes
        ctx['graph_edges'] = edges
        ctx['node_count'] = len(nodes)
        ctx['edge_count'] = len(edges)
        return ctx
