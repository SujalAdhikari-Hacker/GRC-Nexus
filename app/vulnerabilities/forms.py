from django import forms
from django.utils import timezone

from .models import Vulnerability, Finding


class ManualVulnerabilityForm(forms.Form):
    """
    Combined manual entry: creates a Vulnerability record + a Finding on an asset.
    """
    # ---- Vulnerability fields ----
    title = forms.CharField(
        max_length=500,
        widget=forms.TextInput(attrs={'placeholder': 'e.g. Hardcoded credentials in deployment script'}),
        help_text='Short name for the vulnerability'
    )
    description = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={'rows': 3, 'placeholder': 'What is the issue? Where was it found? How was it discovered?'})
    )
    cve_id = forms.CharField(
        max_length=50, required=False,
        widget=forms.TextInput(attrs={'placeholder': 'CVE-2024-XXXXX (leave blank for non-CVE findings)'})
    )
    cvss_score = forms.DecimalField(
        max_digits=3, decimal_places=1, min_value=0, max_value=10,
        initial=5.0
    )
    cvss_severity = forms.ChoiceField(
        choices=Vulnerability.SEVERITY_CHOICES, initial='medium'
    )

    # ---- Finding fields ----
    asset = forms.ModelChoiceField(queryset=None)
    port = forms.CharField(max_length=20, required=False)
    evidence = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={'rows': 3, 'placeholder': 'Scanner output, exploit proof, manual observation, etc.'})
    )

    assigned_to = forms.ModelChoiceField(queryset=None, required=False)
    assigned_team = forms.ModelChoiceField(queryset=None, required=False)

    status = forms.ChoiceField(choices=Finding.STATUS_CHOICES, initial='new')
    discovered_date = forms.DateField(
        widget=forms.DateInput(attrs={'type': 'date'}), initial=timezone.now().date
    )
    sla_due_date = forms.DateField(
        required=False, widget=forms.DateInput(attrs={'type': 'date'}),
        help_text='Optional — leave blank to auto-compute SLA from severity (Critical=7d, High=30d, Medium=90d, Low=180d).'
    )
    solution = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={'rows': 3, 'placeholder': 'How should this be fixed?'})
    )
    remediation_notes = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={'rows': 2})
    )

    def __init__(self, *args, user=None, organization=None, **kwargs):
        super().__init__(*args, **kwargs)
        from assets.models import Asset
        from core.mixins import exclude_anonymous_user_from_form
        from core.models import Department, real_users
        from core.tenancy import resolve_user_active_organization

        self.fields['asset'].queryset = Asset.objects.filter(is_active=True).order_by('asset_id')
        self.fields['assigned_to'].queryset = real_users().filter(is_active=True).order_by('username')
        self.fields['assigned_team'].queryset = Department.objects.all().order_by('name')
        active_org = resolve_user_active_organization(user, organization=organization)
        if user is not None or active_org is not None:
            exclude_anonymous_user_from_form(self, user=user, organization=active_org)

    def clean(self):
        cleaned = super().clean()
        cve_id = (cleaned.get('cve_id') or '').strip()
        if cve_id:
            # Check for existing CVE
            existing = Vulnerability.objects.filter(cve_id__iexact=cve_id).first()
            if existing:
                cleaned['existing_vulnerability'] = existing
        return cleaned


class ScannerImportForm(forms.Form):
    """Upload scanner output (Nmap, OpenVAS, Nessus, OWASP ZAP, Trivy, SARIF, CSV/JSON)."""

    file = forms.FileField(
        label='Scanner export (.xml, .nessus, .json, .sarif, or .csv)',
        widget=forms.ClearableFileInput(attrs={
            'class': 'form-control',
            'accept': '.xml,.nessus,.json,.sarif,.csv',
        }),
        help_text=(
            'Max 5 MB. Supports Nmap (-oX XML), OpenVAS/Greenbone (XML/CSV), '
            'Nessus (.nessus XML/CSV), OWASP ZAP (JSON/XML), Trivy JSON, SARIF 2.1.0, and CSV.'
        ),
    )
    owner_dept = forms.ModelChoiceField(
        queryset=None,
        required=False,
        label='Target department for new assets',
        widget=forms.Select(attrs={'class': 'form-select'}),
        help_text='Department assigned to newly discovered devices/hosts (defaults to your department or org primary).',
    )
    default_asset = forms.ModelChoiceField(
        queryset=None,
        required=False,
        label='Fallback asset (optional)',
        widget=forms.Select(attrs={'class': 'form-select'}),
        help_text='Used when a CSV/JSON row omits host/IP/FQDN/asset ID.',
    )
    scanner_label = forms.CharField(
        max_length=80,
        required=False,
        label='Scanner label override (optional)',
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Auto-detected from Nmap / OpenVAS / Nessus / ZAP',
        }),
    )
    auto_create_assets = forms.BooleanField(
        required=False,
        initial=True,
        label='Auto-discover & add/update Assets',
        help_text='Create new tenant assets for newly discovered IPs, hostnames, or web apps and enrich OS/ports on existing ones.',
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'}),
    )
    auto_create_risks = forms.BooleanField(
        required=False,
        initial=True,
        label='Auto-create & recalculate Risks (High/Critical & KEV)',
        help_text='Automatically raise or refresh Risk Register items linked to affected assets and check appetite breaches.',
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'}),
    )
    auto_update_compliance = forms.BooleanField(
        required=False,
        initial=True,
        label='Auto-update Compliance Assessments & Controls',
        help_text='Flag impacted framework controls and downgrade contradicted Effective controls automatically.',
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'}),
    )
    auto_create_tickets = forms.BooleanField(
        required=False,
        initial=False,
        label='Auto-create Remediation Tickets (High/Critical)',
        help_text='Open SLA-tracked remediation tickets for High & Critical findings without an existing open ticket.',
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'}),
    )

    def __init__(self, *args, user=None, organization=None, **kwargs):
        super().__init__(*args, **kwargs)
        from assets.models import Asset
        from core.mixins import writable_queryset
        from core.models import Department

        asset_qs = Asset.objects.filter(is_active=True)
        dept_qs = Department.objects.all()
        if organization is not None:
            asset_qs = asset_qs.filter(organization=organization)
            dept_qs = dept_qs.filter(organization=organization)

        if user is not None:
            asset_qs = writable_queryset(asset_qs, user, organization=organization)
            if not (getattr(user, 'is_superadmin', False) or getattr(user, 'is_auditor', False)):
                if getattr(user, 'department_id', None) and organization is None:
                    dept_qs = dept_qs.filter(pk=user.department_id)
        else:
            asset_qs = asset_qs.none()
            dept_qs = dept_qs.none()

        self.fields['default_asset'].queryset = asset_qs.order_by('asset_id')
        self.fields['owner_dept'].queryset = dept_qs.order_by('name')
        if organization is not None:
            default_dept = organization.get_default_department()
            if default_dept is not None:
                self.fields['owner_dept'].initial = default_dept
        elif user is not None and getattr(user, 'department_id', None):
            self.fields['owner_dept'].initial = user.department_id


class FindingUpdateForm(forms.ModelForm):
    """In-app edit form for vulnerability finding workflow and remediation details."""

    class Meta:
        model = Finding
        fields = [
            'port',
            'status',
            'assigned_to',
            'assigned_team',
            'sla_due_date',
            'evidence',
            'solution',
            'remediation_notes',
        ]
        widgets = {
            'port': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'e.g. 443/tcp'}),
            'status': forms.Select(attrs={'class': 'form-select'}),
            'assigned_to': forms.Select(attrs={'class': 'form-select'}),
            'assigned_team': forms.Select(attrs={'class': 'form-select'}),
            'sla_due_date': forms.DateInput(attrs={'type': 'date', 'class': 'form-control'}),
            'evidence': forms.Textarea(attrs={'rows': 3, 'class': 'form-control'}),
            'solution': forms.Textarea(attrs={'rows': 3, 'class': 'form-control'}),
            'remediation_notes': forms.Textarea(attrs={'rows': 3, 'class': 'form-control'}),
        }

    def __init__(self, *args, user=None, organization=None, **kwargs):
        super().__init__(*args, **kwargs)
        from core.mixins import exclude_anonymous_user_from_form
        from core.models import Department, real_users
        from core.tenancy import resolve_user_active_organization

        self.fields['assigned_to'].queryset = real_users().filter(is_active=True).order_by('username')
        self.fields['assigned_team'].queryset = Department.objects.all().order_by('name')
        active_org = resolve_user_active_organization(user, organization=organization)
        if user is not None or active_org is not None:
            exclude_anonymous_user_from_form(self, user=user, organization=active_org)

