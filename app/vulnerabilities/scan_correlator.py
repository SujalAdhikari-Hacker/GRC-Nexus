"""Automated multi-module GRC correlation engine for scanner uploads.

Takes parsed scanner hosts and findings (from Nmap, OpenVAS, Nessus, OWASP ZAP,
Trivy, SARIF, or CSV/JSON) and automatically propagates impacts across:
  1. Asset Inventory (auto-discovery & enrichment of hosts / web apps)
  2. Risk Register (cascading High/Critical findings & recalculating residuals)
  3. Compliance Assessments & Controls (flagging impacted requirements & controls)
  4. Remediation Tickets (optional ticket creation for High/Critical findings)

Every read and write is strictly scoped to the active client organization and
records writable-department boundaries.
"""
from __future__ import annotations

import ipaddress
import re

from django.contrib.contenttypes.models import ContentType
from django.db.models import Q
from django.utils import timezone

from assets.models import Asset
from controls.models import Control
from core.mixins import _is_tenant_compliance_officer, user_can_change, writable_queryset
from frameworks.models import ComplianceAssessment, ComplianceAssessmentItem
from risks.models import Risk
from risks.services import recalculate_residual_for_control, recalculate_risk
from tickets.models import Ticket

from .models import Finding
from .services import cascade_finding_to_risk

_OS_FAMILY_PATTERNS = (
    ('network', ('cisco', 'ios-xe', 'ios xe', 'nx-os', 'junos', 'juniper', 'fortios', 'fortinet', 'palo alto', 'pan-os', 'mikrotik', 'routeros', 'aruba', 'vmware esxi', 'esxi')),
    ('windows', ('windows', 'win32', 'win64', 'microsoft', 'iis')),
    ('linux', ('linux', 'ubuntu', 'debian', 'centos', 'rhel', 'red hat', 'fedora', 'alpine', 'suse', 'rocky', 'alma', 'amazon linux')),
    ('macos', ('mac os', 'macos', 'apple os x', 'darwin')),
    ('unix', ('freebsd', 'openbsd', 'netbsd', 'solaris', 'aix', 'hp-ux', 'sunos', 'unix')),
    ('embedded', ('embedded', 'firmware', 'rtos', 'vxworks', 'printer', 'camera', 'iot')),
)

_HIGH_RISK_SEVERITIES = {'critical', 'high'}
_MEDIUM_PLUS_SEVERITIES = {'critical', 'high', 'medium'}
_ACTIVE_ASSESSMENT_STATUSES = ('draft', 'in_progress', 'under_review')
_OPEN_TICKET_CLOSED_STATUSES = ('resolved', 'closed', 'cancelled')

# Domain mapping rules connecting scanner findings to seeded FrameworkControls
# (ISO/IEC 27001, NIST CSF, CIS Controls, PCI DSS, SOC 2, GDPR, NRB Directives).
DOMAIN_KEYWORDS = {
    'vulnerability_mgmt': (
        'vulnerability', 'vulnerabilities', 'patch', 'flaw', 'remediation',
        'update', 'software updates', 'technical vulnerabilities', 'scanning',
        'malware', 'cve',
    ),
    'web_app_security': (
        'application security', 'secure coding', 'secure development',
        'web application', 'input validation', 'injection', 'testing',
        'application layer', 'owasp', 'software security',
    ),
    'cryptography_tls': (
        'cryptograph', 'encryption', 'cipher', 'tls', 'ssl', 'certificate',
        'key management', 'data-in-transit', 'in transit', 'communication',
    ),
    'network_security': (
        'network security', 'firewall', 'network architecture', 'filtering',
        'segmentation', 'port', 'remote access', 'segregation in networks',
        'network services', 'unnecessary services',
    ),
    'access_auth': (
        'access control', 'authentication', 'privileged', 'password',
        'credential', 'identity', 'session', 'authorization', 'aaa',
    ),
    'asset_inventory': (
        'asset inventory', 'inventory of', 'authorized assets', 'unauthorized assets',
        'active discovery', 'hardware assets', 'software assets', 'asset management',
    ),
}

_FINDING_DOMAIN_RULES = (
    (
        'web_app_security',
        re.compile(
            r'\b(xss|cross[- ]site|sql[- ]?inject|sqli|csrf|ssrf|xxe|deserializ|'
            r'command injection|path traversal|directory traversal|open redirect|'
            r'clickjacking|cors|csp|header|cookie|httpOnly|samesite|owasp|zap|'
            r'cwe-(?:79|89|78|94|22|352|502|601|614|918))\b',
            re.IGNORECASE,
        ),
    ),
    (
        'cryptography_tls',
        re.compile(
            r'\b(tls|ssl|cipher|certificate|x\.?509|sweet32|poodle|heartbleed|'
            r'weak key|rc4|des|3des|md5|sha-?1|self-signed|expired cert|'
            r'cleartext|unencrypted|hsts|cwe-(?:295|310|311|319|326|327))\b',
            re.IGNORECASE,
        ),
    ),
    (
        'network_security',
        re.compile(
            r'\b(telnet|ftp\b|smb\b|rdp\b|vnc|snmp|rpcbind|netbios|nfs|open port|'
            r'exposed.*port|exposed.*service|unnecessary service|firewall|'
            r'dns recursion|ntp amplification|redis|mongodb|docker.*api)\b',
            re.IGNORECASE,
        ),
    ),
    (
        'access_auth',
        re.compile(
            r'\b(password|credential|authentication|default login|anonymous|'
            r'brute[- ]force|privilege|ssh|ldap|kerberos|session fixation|'
            r'broken auth|jwt|oauth|cwe-(?:287|288|306|307|521|798|862|863))\b',
            re.IGNORECASE,
        ),
    ),
)


def valid_ip(value: str | None) -> str | None:
    """Return canonical IPv4/IPv6 string if valid, else None."""
    text = (value or '').strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def infer_os_family(os_text: str | None) -> str:
    """Infer an ``Asset.OS_FAMILY_CHOICES`` key from scanner OS fingerprints."""
    raw = (os_text or '').strip().lower()
    if not raw:
        return 'other'
    for family, keywords in _OS_FAMILY_PATTERNS:
        if any(kw in raw for kw in keywords):
            return family
    return 'other'


def infer_asset_type(os_text: str | None, open_ports=None, is_web_app: bool = False) -> str:
    """Infer an ``Asset.ASSET_TYPE_CHOICES`` key from host telemetry."""
    if is_web_app:
        return 'software'
    raw = (os_text or '').strip().lower()
    if any(k in raw for k in ('cisco', 'juniper', 'forti', 'firewall', 'router', 'switch', 'palo alto', 'mikrotik', 'gateway')):
        return 'network'
    return 'hardware'


def resolve_target_department(user, organization=None, requested_dept=None):
    """Determine the target Department for auto-created assets/records cleanly."""
    if requested_dept is not None:
        if organization is not None and getattr(requested_dept, 'organization_id', None) not in (None, organization.pk):
            raise ValueError('Selected department does not belong to the active client organization.')
        if getattr(user, 'is_superadmin', False) or getattr(user, 'is_auditor', False):
            return requested_dept
        if getattr(user, 'department_id', None) == requested_dept.pk or (
            organization is not None and requested_dept.organization_id == organization.pk
        ):
            return requested_dept
        raise ValueError('You are not authorised to import assets into that department.')

    user_dept = getattr(user, 'department', None)
    if user_dept is not None:
        if organization is None or user_dept.organization_id in (None, organization.pk):
            return user_dept

    if organization is not None:
        return organization.get_default_department()

    from core.models import Department
    return Department.objects.order_by('id').first()


def _normalize_asset_name(host: dict) -> str:
    for key in ('name', 'fqdn', 'hostname', 'ip'):
        val = str(host.get(key) or '').strip()
        if len(val) >= 3:
            return val[:200]
    raw = str(host.get('ip') or host.get('hostname') or host.get('fqdn') or 'Discovered Host').strip()
    return (raw if len(raw) >= 3 else f'Host {raw}')[:200]


def _build_asset_description(host: dict) -> str:
    scanner = host.get('scanner') or 'Scanner'
    target = host.get('fqdn') or host.get('hostname') or host.get('ip') or host.get('name') or 'target'
    parts = [f'Auto-discovered via {scanner} network/vulnerability scan for {target}.']
    if host.get('os_version'):
        parts.append(f"OS: {host['os_version']}.")
    ports = host.get('open_ports') or []
    if ports:
        preview = ', '.join(str(p) for p in ports[:12])
        suffix = f' (+{len(ports) - 12} more)' if len(ports) > 12 else ''
        parts.append(f'Open services/ports: {preview}{suffix}.')
    desc = ' '.join(parts)
    if len(desc) < 20:
        desc = f'{desc} Imported automatically into asset register.'
    return desc


def _append_scan_note(existing_text: str, marker: str, note: str, max_len: int = 2000) -> str:
    base = (existing_text or '').strip()
    if marker in base or note in base:
        return base
    combined = f'{base}\n{note}'.strip() if base else note
    return combined[:max_len]


def _highest_severity_for_host(host: dict, findings: list[dict]) -> str:
    keys = {
        str(host.get(k) or '').strip().lower()
        for k in ('ip', 'hostname', 'fqdn', 'name')
        if str(host.get(k) or '').strip()
    }
    sev_order = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'none': 0}
    best = 0
    best_name = 'none'
    for row in findings:
        target = str(row.get('asset') or '').strip().lower()
        if target and target in keys:
            val = sev_order.get(row.get('severity', 'none'), 0)
            if val > best:
                best = val
                best_name = row['severity']
    return best_name


def _index_asset(asset: Asset, index: dict, allowed_pks: set[int]) -> None:
    allowed_pks.add(asset.pk)
    for candidate in (asset.asset_id, asset.ip_address, asset.hostname, asset.fqdn, asset.name):
        key = str(candidate or '').strip().lower()
        if key and key not in index:
            index[key] = asset


def upsert_discovered_assets(
    hosts: list[dict],
    findings: list[dict],
    user,
    organization,
    owner_dept,
    asset_index: dict,
    allowed_pks: set[int],
    *,
    auto_create: bool = False,
):
    """Match discovered scanner hosts to writable Assets; optionally auto-create/enrich.

    Returns ``(assets_created, assets_updated, host_errors)`` where the first two
    lists contain lightweight dicts for reporting and UI links.
    """
    assets_created = []
    assets_updated = []
    host_errors = []
    seen_updated_pks = set()

    # Precompute cross-dept/org existing keys so we never create duplicates for
    # read-only assets belonging to another department in the same org.
    if not auto_create or not hosts:
        # Even when auto_create=False, enrich already-matched writable hosts!
        for host in hosts:
            matched = None
            for k in ('ip', 'fqdn', 'hostname', 'name'):
                val = str(host.get(k) or '').strip().lower()
                if val and val in asset_index:
                    matched = asset_index[val]
                    break
            if matched is not None and matched.pk not in seen_updated_pks:
                if _enrich_existing_asset(matched, host, user):
                    seen_updated_pks.add(matched.pk)
                    assets_updated.append(_serialize_asset_summary(matched, host))
        return assets_created, assets_updated, host_errors

    existing_scope = Asset.objects.filter(is_active=True)
    if organization is not None:
        existing_scope = existing_scope.filter(organization=organization)

    for host in hosts:
        candidates = [
            str(host.get(k) or '').strip()
            for k in ('ip', 'fqdn', 'hostname', 'name')
            if str(host.get(k) or '').strip()
        ]
        matched = None
        for cand in candidates:
            if cand.lower() in asset_index:
                matched = asset_index[cand.lower()]
                break

        if matched is not None:
            if matched.pk not in seen_updated_pks:
                changed = _enrich_existing_asset(matched, host, user)
                seen_updated_pks.add(matched.pk)
                if changed:
                    assets_updated.append(_serialize_asset_summary(matched, host))
            continue

        # Refuse to duplicate an asset that exists in another non-writable dept
        conflict = None
        if candidates:
            q_conflict = Q()
            for cand in candidates:
                ip_val = valid_ip(cand)
                if ip_val:
                    q_conflict |= Q(ip_address=ip_val)
                q_conflict |= Q(hostname__iexact=cand) | Q(fqdn__iexact=cand) | Q(name__iexact=cand)
            if q_conflict:
                conflict = existing_scope.filter(q_conflict).exclude(pk__in=allowed_pks).first()
        if conflict is not None:
            host_errors.append(
                f'Host "{candidates[0]}" already exists in department "{conflict.owner_dept}" (not writable).'
            )
            continue

        if owner_dept is None:
            host_errors.append(
                f'Cannot auto-create asset for "{candidates[0] if candidates else "host"}": no target department.'
            )
            continue

        ip_val = valid_ip(host.get('ip'))
        hostname_val = str(host.get('hostname') or '')[:200].strip()
        fqdn_val = str(host.get('fqdn') or '')[:300].strip()
        os_version_val = str(host.get('os_version') or '')[:100].strip()
        os_family_val = host.get('os_family') or infer_os_family(os_version_val)
        is_web = bool(host.get('is_web_app'))
        asset_type_val = host.get('asset_type') or infer_asset_type(
            os_version_val, host.get('open_ports'), is_web_app=is_web
        )
        max_sev = _highest_severity_for_host(host, findings)
        criticality = 3 if max_sev in _HIGH_RISK_SEVERITIES else 2

        asset = Asset(
            name=_normalize_asset_name(host),
            hostname=hostname_val,
            ip_address=ip_val,
            fqdn=fqdn_val,
            asset_type=asset_type_val,
            os_family=os_family_val if os_family_val in dict(Asset.OS_FAMILY_CHOICES) else 'other',
            os_version=os_version_val,
            owner_dept=owner_dept,
            organization=organization,
            criticality=criticality,
            description=_build_asset_description(host),
            created_by=user,
            updated_by=user,
        )
        asset.save()
        _index_asset(asset, asset_index, allowed_pks)
        assets_created.append(_serialize_asset_summary(asset, host))

    return assets_created, assets_updated, host_errors


def _enrich_existing_asset(asset: Asset, host: dict, user) -> bool:
    update_fields = []
    ip_val = valid_ip(host.get('ip'))
    if ip_val and not asset.ip_address:
        asset.ip_address = ip_val
        update_fields.append('ip_address')

    hostname_val = str(host.get('hostname') or '')[:200].strip()
    if hostname_val and not asset.hostname:
        asset.hostname = hostname_val
        update_fields.append('hostname')

    fqdn_val = str(host.get('fqdn') or '')[:300].strip()
    if fqdn_val and not asset.fqdn:
        asset.fqdn = fqdn_val
        update_fields.append('fqdn')

    os_ver = str(host.get('os_version') or '')[:100].strip()
    if os_ver and not asset.os_version:
        asset.os_version = os_ver
        update_fields.append('os_version')
        if not asset.os_family or asset.os_family == 'other':
            asset.os_family = infer_os_family(os_ver)
            update_fields.append('os_family')

    ports = host.get('open_ports') or []
    if ports:
        scanner = host.get('scanner') or 'Scanner'
        preview = ', '.join(str(p) for p in ports[:12])
        note = f'[{scanner} Scan] Open services: {preview}'
        new_desc = _append_scan_note(asset.description, f'Open services: {preview}', note)
        if new_desc != asset.description:
            asset.description = new_desc
            update_fields.append('description')

    if not update_fields:
        return False

    asset.updated_by = user
    update_fields.append('updated_by')
    asset.save(update_fields=update_fields)
    return True


def _serialize_asset_summary(asset: Asset, host: dict) -> dict:
    return {
        'pk': asset.pk,
        'asset_id': asset.asset_id,
        'name': asset.name,
        'ip_address': asset.ip_address or '',
        'asset_type': asset.get_asset_type_display(),
        'os_version': asset.os_version or '',
        'open_ports': list(host.get('open_ports') or [])[:10],
    }


def sync_scan_risks(
    findings: list[dict],
    user,
    scanner_label: str,
    *,
    pre_existing_finding_risk_ids: set[int] | None = None,
):
    """Ensure open High/Critical (or KEV) findings create/update tenant Risk entries.

    ``findings`` is a list of dicts ``{'finding': Finding, 'is_new': bool}``.
    Returns ``(risks_created, risks_updated, risk_summaries)``.
    """
    pre_existing = pre_existing_finding_risk_ids or set()
    created_count = 0
    updated_count = 0
    seen_risk_pks = set()
    risk_summaries = []

    for entry in findings:
        finding = entry['finding']
        is_new_finding = entry['is_new']
        if finding.status in Finding.CLOSED_STATUSES:
            continue

        vuln = finding.vulnerability
        cvss = float(vuln.cvss_score or 0)
        is_high_or_crit = (
            vuln.cvss_severity in _HIGH_RISK_SEVERITIES
            or cvss >= 7.0
            or bool(vuln.kev_status)
        )
        already_has_risk = Risk.objects.filter(source_finding=finding).exists()
        if not is_high_or_crit and not already_has_risk:
            continue

        risk, cascade_created = cascade_finding_to_risk(finding)
        changed_fields = []
        if risk.organization_id is None and finding.organization_id is not None:
            risk.organization = finding.organization
            changed_fields.append('organization')
        if not risk.vulnerability:
            risk.vulnerability = f'{vuln.title[:200]} on {finding.asset.name}'[:300]
            changed_fields.append('vulnerability')
        if not risk.threat:
            risk.threat = f'Exploitation of {vuln.cve_id or vuln.title[:120]}'[:300]
            changed_fields.append('threat')
        if getattr(user, 'pk', None):
            risk.updated_by = user
            changed_fields.append('updated_by')
            if not risk.created_by_id:
                risk.created_by = user
                changed_fields.append('created_by')

        if changed_fields:
            risk.save(update_fields=changed_fields)
        recalculate_risk(risk)

        # Determine if this risk was newly raised during this scan run (either by
        # Finding post_save signal when Finding was just created, or directly here).
        was_created_this_scan = bool(
            cascade_created
            or is_new_finding
            or finding.pk not in pre_existing
        )
        if risk.pk not in seen_risk_pks:
            seen_risk_pks.add(risk.pk)
            if was_created_this_scan:
                created_count += 1
            else:
                updated_count += 1
            risk_summaries.append({
                'pk': risk.pk,
                'title': risk.title,
                'inherent_score': risk.inherent_score,
                'residual_score': risk.residual_score,
                'severity_band': risk.severity_band,
                'appetite_breached': risk.appetite_breached,
                'created': was_created_this_scan,
            })

    return created_count, updated_count, risk_summaries


def classify_finding_domains(finding: Finding) -> set[str]:
    """Map a Finding to compliance control domains."""
    domains = {'vulnerability_mgmt'}
    vuln = finding.vulnerability
    text_blob = ' '.join(
        filter(
            None,
            [
                vuln.title,
                vuln.cve_id,
                vuln.description,
                finding.port,
                finding.evidence,
                finding.solution,
            ],
        )
    )
    for domain, pattern in _FINDING_DOMAIN_RULES:
        if pattern.search(text_blob):
            domains.add(domain)
    return domains


def _matching_framework_controls_q(domains: set[str]) -> Q:
    q = Q()
    for domain in domains:
        for kw in DOMAIN_KEYWORDS.get(domain, ()):
            q |= Q(framework_control__title__icontains=kw) | Q(framework_control__description__icontains=kw)
    return q


def _worst_severity(sev_a: str, sev_b: str) -> str:
    rank = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'none': 0}
    return sev_a if rank.get(sev_a, 0) >= rank.get(sev_b, 0) else sev_b


def sync_scan_compliance(
    findings: list[dict],
    discovered_hosts: list[dict],
    user,
    organization,
    owner_dept,
    scanner_label: str,
):
    """Automatically update ComplianceAssessment items & Controls from scan results.

    Respects RBAC: tenant Compliance Officers cannot mutate assessment scoring.
    Strictly scoped to the active client organization (or user's writable depts).
    """
    if _is_tenant_compliance_officer(user):
        return {
            'compliance_items_updated': 0,
            'assessments_created': 0,
            'controls_flagged': 0,
            'impacted_compliance': [],
            'flagged_controls': [],
        }

    # Build domain -> worst severity & sample finding titles from open findings
    domain_severity: dict[str, str] = {}
    domain_examples: dict[str, list[str]] = {}
    domain_due_date: dict[str, object] = {}

    for entry in findings:
        finding = entry['finding']
        if finding.status in Finding.CLOSED_STATUSES:
            continue
        sev = finding.vulnerability.cvss_severity or 'medium'
        label = finding.vulnerability.cve_id or finding.vulnerability.title[:60]
        host_label = finding.asset.name[:40]
        sample = f'{label} on {host_label}'
        for domain in classify_finding_domains(finding):
            domain_severity[domain] = _worst_severity(domain_severity.get(domain, 'none'), sev)
            bucket = domain_examples.setdefault(domain, [])
            if sample not in bucket and len(bucket) < 3:
                bucket.append(sample)
            if finding.sla_due_date:
                prev_due = domain_due_date.get(domain)
                if prev_due is None or finding.sla_due_date < prev_due:
                    domain_due_date[domain] = finding.sla_due_date

    # If hosts were discovered cleanly (even from host-discovery-only Nmap XML),
    # record positive asset-inventory coverage signal.
    has_asset_discovery = bool(discovered_hosts)
    if not domain_severity and not has_asset_discovery:
        return {
            'compliance_items_updated': 0,
            'assessments_created': 0,
            'controls_flagged': 0,
            'impacted_compliance': [],
            'flagged_controls': [],
        }

    assessments_qs = ComplianceAssessment.objects.filter(status__in=_ACTIVE_ASSESSMENT_STATUSES)
    if organization is not None:
        assessments_qs = assessments_qs.filter(organization=organization)
    else:
        assessments_qs = writable_queryset(assessments_qs, user)

    assessments = list(assessments_qs.select_related('framework'))
    assessments_created = 0

    # Bootstrap an active assessment for the client's primary assigned framework if none exists yet.
    if not assessments and organization is not None and owner_dept is not None:
        primary_fw = organization.assigned_frameworks.order_by('name').first()
        if primary_fw is not None:
            assessment = ComplianceAssessment.objects.create(
                framework=primary_fw,
                name=f'{primary_fw.name} Automated Readiness Assessment',
                description=f'Auto-initialized on {timezone.localdate()} during {scanner_label or "Scanner"} scan ingestion.',
                status='in_progress',
                assessor=user if getattr(user, 'pk', None) else None,
                owner_dept=owner_dept,
                organization=organization,
                assessment_date=timezone.localdate(),
                created_by=user if getattr(user, 'pk', None) else None,
                updated_by=user if getattr(user, 'pk', None) else None,
            )
            bulk_items = [
                ComplianceAssessmentItem(
                    assessment=assessment,
                    framework_control=fc,
                    status='not_assessed',
                    created_by=user if getattr(user, 'pk', None) else None,
                    updated_by=user if getattr(user, 'pk', None) else None,
                )
                for fc in primary_fw.controls.all()
            ]
            if bulk_items:
                ComplianceAssessmentItem.objects.bulk_create(bulk_items)
            assessments = [assessment]
            assessments_created = 1

    today = timezone.localdate()
    scanner_tag = scanner_label or 'Scanner'
    marker_prefix = f'[Auto-Scan {today:%Y-%m-%d} · {scanner_tag}]'

    active_domains = set(domain_severity.keys())
    if has_asset_discovery:
        active_domains.add('asset_inventory')

    impacted_items = []
    impacted_fc_ids_high_crit = set()
    updated_item_count = 0

    if assessments and active_domains:
        domain_q = _matching_framework_controls_q(active_domains)
        items = (
            ComplianceAssessmentItem.objects
            .filter(assessment__in=assessments)
            .exclude(status='na')
            .filter(domain_q)
            .select_related('assessment', 'assessment__framework', 'framework_control')
        )

        # Avoid exploding notes across 100+ items if a keyword matches too broadly;
        # evaluate exact domain match cleanly per item.
        rank = {'non_compliant': 3, 'partial': 2, 'compliant': 1, 'not_assessed': 0}
        touched_assessment_pks = set()

        for item in items:
            fc_text = f'{item.framework_control.title} {item.framework_control.description}'.lower()
            matched_domains = [
                d for d in active_domains
                if any(kw in fc_text for kw in DOMAIN_KEYWORDS.get(d, ()))
            ]
            if not matched_domains:
                continue

            # Determine worst finding severity across matched finding domains
            worst_sev = 'none'
            sample_refs = []
            due_candidate = None
            for d in matched_domains:
                if d in domain_severity:
                    worst_sev = _worst_severity(worst_sev, domain_severity[d])
                    for s in domain_examples.get(d, []):
                        if s not in sample_refs and len(sample_refs) < 3:
                            sample_refs.append(s)
                    d_due = domain_due_date.get(d)
                    if d_due and (due_candidate is None or d_due < due_candidate):
                        due_candidate = d_due

            target_status = None
            if worst_sev in _HIGH_RISK_SEVERITIES:
                target_status = 'non_compliant'
                impacted_fc_ids_high_crit.add(item.framework_control_id)
            elif worst_sev == 'medium':
                target_status = 'partial'
            elif 'asset_inventory' in matched_domains and has_asset_discovery:
                if item.status == 'not_assessed':
                    target_status = 'partial'

            if target_status is None:
                continue

            old_status = item.status
            # Never silently improve non_compliant -> partial or overwrite already non_compliant with lesser state
            if rank.get(target_status, 0) < rank.get(old_status, 0):
                final_status = old_status
            else:
                final_status = target_status

            note_body = (
                f'{marker_prefix} Findings detected ({", ".join(sample_refs)}).'
                if sample_refs
                else f'{marker_prefix} Discovered {len(discovered_hosts)} active host(s) during scan.'
            )
            new_notes = _append_scan_note(item.notes, marker_prefix, note_body)
            item_changed = False
            fields_to_update = []

            if final_status != old_status:
                item.status = final_status
                fields_to_update.append('status')
                item_changed = True
            if new_notes != item.notes:
                item.notes = new_notes
                fields_to_update.append('notes')
                item_changed = True
            if final_status in ('non_compliant', 'partial') and due_candidate and not item.target_remediation_date:
                item.target_remediation_date = due_candidate
                fields_to_update.append('target_remediation_date')
                item_changed = True

            if not item_changed:
                continue

            if getattr(user, 'pk', None):
                item.updated_by = user
                fields_to_update.append('updated_by')
            item.save(update_fields=fields_to_update)
            touched_assessment_pks.add(item.assessment_id)
            updated_item_count += 1
            impacted_items.append({
                'assessment_pk': item.assessment_id,
                'assessment_id': item.assessment.assessment_id,
                'framework': item.assessment.framework.name,
                'code': item.framework_control.code,
                'title': item.framework_control.title,
                'old_status': old_status,
                'new_status': final_status,
            })

        if touched_assessment_pks:
            ComplianceAssessment.objects.filter(
                pk__in=touched_assessment_pks,
                status='draft',
            ).update(status='in_progress', updated_at=timezone.now())

    # Flag tenant Controls whose mapped framework controls suffered High/Critical findings.
    flagged_controls = []
    if impacted_fc_ids_high_crit:
        ctrl_qs = Control.objects.filter(
            Q(framework_controls__pk__in=impacted_fc_ids_high_crit)
            | Q(framework_mappings__framework_control_id__in=impacted_fc_ids_high_crit),
            effectiveness_rating='effective',
        ).exclude(lifecycle_status='retired').distinct()
        if organization is not None:
            ctrl_qs = ctrl_qs.filter(organization=organization)
        else:
            ctrl_qs = writable_queryset(ctrl_qs, user)

        for ctrl in ctrl_qs:
            if not user_can_change(user, ctrl):
                continue
            ctrl.effectiveness_rating = 'partially_effective'
            ctrl.last_tested = today
            ctrl.implementation_notes = _append_scan_note(
                ctrl.implementation_notes,
                marker_prefix,
                f'{marker_prefix} Downgraded from Effective due to open High/Critical scanner findings.',
            )
            if getattr(user, 'pk', None):
                ctrl.updated_by = user
            ctrl.save()
            recalculate_residual_for_control(ctrl)
            flagged_controls.append({
                'pk': ctrl.pk,
                'code': ctrl.code,
                'name': ctrl.name,
                'effectiveness': ctrl.get_effectiveness_rating_display(),
            })

    return {
        'compliance_items_updated': updated_item_count,
        'assessments_created': assessments_created,
        'controls_flagged': len(flagged_controls),
        'impacted_compliance': impacted_items,
        'flagged_controls': flagged_controls,
    }


def sync_scan_tickets(findings: list[dict], user, scanner_label: str):
    """Create open remediation Tickets for High/Critical open scan findings."""
    finding_ct = ContentType.objects.get_for_model(Finding)
    scanner_tag = scanner_label or 'Scanner'
    created_tickets = []

    for entry in findings:
        finding = entry['finding']
        if finding.status in Finding.CLOSED_STATUSES:
            continue
        vuln = finding.vulnerability
        cvss = float(vuln.cvss_score or 0)
        if vuln.cvss_severity not in _HIGH_RISK_SEVERITIES and cvss < 7.0:
            continue

        exists = (
            Ticket.objects.filter(content_type=finding_ct, object_id=finding.pk)
            .exclude(status__in=_OPEN_TICKET_CLOSED_STATUSES)
            .exists()
        )
        if exists:
            continue

        priority = 4 if vuln.cvss_severity == 'critical' or cvss >= 9.0 else 3
        cve_part = f'{vuln.cve_id} — ' if vuln.cve_id else ''
        title = f'[{scanner_tag}] Remediate {cve_part}{vuln.title[:160]} ({finding.asset.name[:40]})'[:300]
        desc = (
            f'Auto-generated from {scanner_tag} scan upload.\n'
            f'Asset: {finding.asset.asset_id} - {finding.asset.name}\n'
            f'Port/Service: {finding.port or "N/A"}\n'
            f'CVSS: {vuln.cvss_score} ({vuln.get_cvss_severity_display()})\n\n'
            f'Recommended Solution:\n{finding.solution or "Review vendor advisory and patch affected component."}'
        )
        ticket = Ticket.objects.create(
            title=title,
            description=desc,
            source='vulnerability',
            content_type=finding_ct,
            object_id=finding.pk,
            priority=priority,
            owner_dept=finding.owner_dept,
            organization=finding.organization,
            due_date=finding.sla_due_date,
            created_by=user if getattr(user, 'pk', None) else None,
            updated_by=user if getattr(user, 'pk', None) else None,
        )
        created_tickets.append({
            'pk': ticket.pk,
            'ticket_id': ticket.ticket_id,
            'title': ticket.title,
            'priority': ticket.get_priority_display(),
        })

    return len(created_tickets), created_tickets
