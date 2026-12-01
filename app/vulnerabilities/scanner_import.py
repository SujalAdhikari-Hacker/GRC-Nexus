"""Multi-scanner vulnerability & asset ingestion service.

Supports pure-Python, XXE-hardened parsing of:
  - **Nmap** XML exports (``-oX``) — host discovery, OS, open ports, scripts
  - **OpenVAS / Greenbone (GVM)** XML & CSV reports
  - **Nessus** ``.nessus`` (XML v2) & CSV exports
  - **OWASP ZAP** native JSON & XML reports
  - **Trivy** JSON reports (``Results[].Vulnerabilities[]``)
  - **SARIF 2.1.0** JSON reports (``runs[].results[]``)
  - **Generic / Qualys** CSV and flat/wrapped JSON finding lists

During ingestion, optional automated GRC cascades can:
  1. Auto-discover & enrich client ``Asset`` records
  2. Create/update ``Vulnerability`` and tenant ``Finding`` records
  3. Raise/update tenant ``Risk`` entries & recalculate residual/appetite posture
  4. Update ``ComplianceAssessment`` items & flag ``Control`` effectiveness
  5. Create remediation ``Ticket`` records for High/Critical findings
"""
import csv
import html
import json
import re
import xml.etree.ElementTree as ET
from decimal import Decimal, InvalidOperation
from io import StringIO
from urllib.parse import urlparse

from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime

from assets.models import Asset
from core.mixins import writable_queryset
from risks.models import Risk

from .models import Finding, ScanImport, Vulnerability
from .scan_correlator import (
    infer_asset_type,
    infer_os_family,
    resolve_target_department,
    sync_scan_compliance,
    sync_scan_risks,
    sync_scan_tickets,
    upsert_discovered_assets,
    valid_ip,
)

MAX_SCAN_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_SCAN_ROWS = 5000

_CVE_RE = re.compile(r'CVE-\d{4}-\d{4,}', re.IGNORECASE)
_XXE_RE = re.compile(r'<!\s*(?:DOCTYPE|ENTITY)\b', re.IGNORECASE)
_HTML_TAG_RE = re.compile(r'<[^>]+>')
_CVSS_IN_TEXT_RE = re.compile(r'\bCVSS(?:v\d)?\s*(?:Base\s*)?(?:Score)?\s*[:=]?\s*(\d{1,2}(?:\.\d)?)\b', re.IGNORECASE)

_SEVERITY_MAP = {
    'critical': 'critical',
    'crit': 'critical',
    '4': 'critical',
    'high': 'high',
    '3': 'high',
    'medium': 'medium',
    'med': 'medium',
    'moderate': 'medium',
    '2': 'medium',
    'low': 'low',
    '1': 'low',
    'none': 'none',
    '0': 'none',
    'info': 'none',
    'informational': 'none',
    'note': 'none',
    'log': 'none',
}

_ZAP_CRITICAL_CWES = {77, 78, 89, 94, 502, 918}

_DEFAULT_CVSS = {
    'critical': Decimal('9.5'),
    'high': Decimal('7.5'),
    'medium': Decimal('5.0'),
    'low': Decimal('2.5'),
    'none': Decimal('0.0'),
}

_VALID_FINDING_STATUSES = {key for key, _ in Finding.STATUS_CHOICES}

_RISKY_NMAP_PORTS = {
    21: ('Exposed FTP Cleartext Service', 'medium', '5.3', 'Disable FTP or replace with SFTP/FTPS.'),
    23: ('Exposed Telnet Cleartext Management Service', 'high', '7.5', 'Disable Telnet immediately and enforce SSHv2.'),
    445: ('Exposed SMB File Sharing Service', 'high', '7.5', 'Restrict TCP/445 at firewall boundaries and require SMB signing/encryption.'),
    2375: ('Unencrypted Docker Daemon API Exposed', 'critical', '9.3', 'Bind Docker socket locally or enable mutual TLS on port 2376.'),
    3389: ('Exposed Remote Desktop Protocol (RDP) Service', 'medium', '5.9', 'Place RDP behind VPN/Zero-Trust gateway and enforce NLA + MFA.'),
    5900: ('Exposed VNC Remote Desktop Service', 'high', '7.4', 'Disable public VNC access and tunnel management traffic over SSH/VPN.'),
    6379: ('Exposed Redis In-Memory Store Port', 'high', '7.5', 'Bind Redis to localhost/private subnet and require ACL authentication + TLS.'),
    27017: ('Exposed MongoDB Database Port', 'high', '7.5', 'Restrict TCP/27017 to application subnets and enforce authentication.'),
}

_ALIASES = {
    'cve': ('cve', 'cve_id', 'cveid', 'nvt_oid', 'vulnerability_id', 'vulnerabilityid'),
    'title': ('title', 'name', 'plugin_name', 'nvt_name', 'summary', 'vulnerability', 'pkgname', 'pkg_name'),
    'asset': ('asset', 'asset_id', 'host', 'hostname', 'ip', 'ip_address', 'target', 'fqdn', 'asset_name'),
    'port': ('port', 'service_port'),
    'severity': ('severity', 'risk', 'risk_factor', 'cvss_severity', 'threat', 'level'),
    'cvss': ('cvss', 'cvss_score', 'cvss3_base_score', 'cvss_v3_base_score', 'cvss_base_score', 'score'),
    'description': ('description', 'synopsis', 'details'),
    'solution': ('solution', 'remediation', 'fix', 'fixed_version', 'fixedversion'),
    'evidence': ('evidence', 'plugin_output', 'output', 'proof', 'result', 'message', 'specific_result'),
    'discovered_date': ('discovered_date', 'first_found', 'detected_at', 'date', 'timestamp'),
    'status': ('status',),
}


def _norm_key(key):
    return re.sub(r'[\s.\-]+', '_', str(key or '').strip().lower()).strip('_')


def _pick(norm_dict, field_group):
    for key in _ALIASES[field_group]:
        val = norm_dict.get(key)
        if val is not None and str(val).strip() != '':
            return val
    return None


def _strip_html(value):
    if not value:
        return ''
    text = _HTML_TAG_RE.sub(' ', str(value))
    text = html.unescape(text)
    return re.sub(r'\s+', ' ', text).strip()


def _normalize_cve(raw):
    if not raw:
        return None
    if isinstance(raw, (list, tuple)):
        for item in raw:
            found = _normalize_cve(item)
            if found:
                return found
        return None
    match = _CVE_RE.search(str(raw))
    return match.group(0).upper() if match else None


def _normalize_severity(raw, cvss=None):
    if raw is not None:
        key = str(raw).strip().lower()
        if key in _SEVERITY_MAP:
            return _SEVERITY_MAP[key]
    if cvss is not None:
        try:
            score = float(cvss)
            if score >= 9.0:
                return 'critical'
            if score >= 7.0:
                return 'high'
            if score >= 4.0:
                return 'medium'
            if score > 0:
                return 'low'
            return 'none'
        except (TypeError, ValueError):
            pass
    return 'medium'


def _normalize_cvss(raw, severity):
    if raw is not None and str(raw).strip() != '':
        try:
            val = Decimal(str(raw).strip())
            if val < 0:
                val = Decimal('0.0')
            elif val > 10:
                val = Decimal('10.0')
            return val.quantize(Decimal('0.1'))
        except (InvalidOperation, ValueError):
            pass
    return _DEFAULT_CVSS.get(severity, Decimal('5.0'))


def _normalize_date(raw):
    if raw is None or str(raw).strip() == '':
        return timezone.localdate()
    text = str(raw).strip()
    dt = parse_datetime(text)
    if dt is not None:
        return dt.date()
    day = parse_date(text)
    if day is not None:
        return day
    return timezone.localdate()


def _normalize_port(raw):
    if raw is None:
        return ''
    text = str(raw).strip()
    if text.lower() in ('', '0', '0/tcp', '0/udp', 'none', 'general/tcp', 'general/udp'):
        return ''
    return text[:20]


def _normalize_mapping(item):
    if not isinstance(item, dict):
        raise ValueError('Each finding record must be an object/mapping.')
    norm = {_norm_key(k): v for k, v in item.items()}
    raw_cvss = _pick(norm, 'cvss')
    severity = _normalize_severity(_pick(norm, 'severity'), cvss=raw_cvss)
    cvss = _normalize_cvss(raw_cvss, severity)
    if _pick(norm, 'severity') is None and raw_cvss is not None:
        severity = _normalize_severity(None, cvss=cvss)

    cve_id = _normalize_cve(_pick(norm, 'cve'))
    title_raw = _pick(norm, 'title')
    if not cve_id and title_raw:
        cve_id = _normalize_cve(title_raw)
    title = str(title_raw or cve_id or '').strip()[:500]

    raw_status = str(_pick(norm, 'status') or 'new').strip().lower()
    status = raw_status if raw_status in _VALID_FINDING_STATUSES else 'new'

    return {
        'cve_id': cve_id,
        'title': title,
        'asset': str(_pick(norm, 'asset') or '').strip(),
        'port': _normalize_port(_pick(norm, 'port')),
        'severity': severity,
        'cvss_score': cvss,
        'description': str(_pick(norm, 'description') or '').strip(),
        'solution': str(_pick(norm, 'solution') or '').strip(),
        'evidence': str(_pick(norm, 'evidence') or '').strip(),
        'discovered_date': _normalize_date(_pick(norm, 'discovered_date')),
        'status': status,
    }


def parse_scanner_csv(text):
    """Parse scanner CSV text into normalized finding dictionaries."""
    if not text or not text.strip():
        return []
    reader = csv.DictReader(StringIO(text))
    if not reader.fieldnames:
        raise ValueError('CSV file has no header row.')
    rows = []
    for raw_row in reader:
        if len(rows) >= MAX_SCAN_ROWS:
            raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')
        if not any(str(v or '').strip() for v in raw_row.values()):
            continue
        rows.append(_normalize_mapping(raw_row))
    return rows


def _extract_trivy_cvss(vuln):
    cvss_map = vuln.get('CVSS') or {}
    if isinstance(cvss_map, dict):
        scores = []
        for entry in cvss_map.values():
            if isinstance(entry, dict):
                for key in ('V3Score', 'V2Score'):
                    if entry.get(key) is not None:
                        scores.append(entry[key])
        if scores:
            return max(scores, key=lambda v: float(v))
    return vuln.get('CvssScore')


def _parse_trivy_json(data):
    rows = []
    for result in data.get('Results') or []:
        if not isinstance(result, dict):
            continue
        target = str(result.get('Target') or data.get('ArtifactName') or '').strip()
        for vuln in result.get('Vulnerabilities') or []:
            if len(rows) >= MAX_SCAN_ROWS:
                raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')
            if not isinstance(vuln, dict):
                continue
            pkg = vuln.get('PkgName') or ''
            installed = vuln.get('InstalledVersion') or ''
            fixed = vuln.get('FixedVersion') or ''
            solution = f'Upgrade {pkg} to {fixed}'.strip() if fixed and pkg else fixed
            evidence = f'Package: {pkg} {installed}'.strip() if pkg else ''
            rows.append(_normalize_mapping({
                'cve_id': vuln.get('VulnerabilityID'),
                'title': vuln.get('Title') or (f'{vuln.get("VulnerabilityID")} in {pkg}'.strip() if pkg else ''),
                'asset': target,
                'severity': vuln.get('Severity'),
                'cvss': _extract_trivy_cvss(vuln),
                'description': vuln.get('Description') or '',
                'solution': solution,
                'evidence': evidence,
            }))
    return rows


def _parse_sarif_json(data):
    _sarif_level_map = {'error': 'high', 'warning': 'medium', 'note': 'low', 'none': 'none'}
    rows = []
    for run in data.get('runs') or []:
        if not isinstance(run, dict):
            continue
        driver = ((run.get('tool') or {}).get('driver') or {})
        rules = {}
        for rule in driver.get('rules') or []:
            if isinstance(rule, dict) and rule.get('id'):
                rules[rule['id']] = rule

        for res in run.get('results') or []:
            if len(rows) >= MAX_SCAN_ROWS:
                raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')
            if not isinstance(res, dict):
                continue
            rule_id = res.get('ruleId') or ''
            rule_meta = rules.get(rule_id) or {}
            props = {**(rule_meta.get('properties') or {}), **(res.get('properties') or {})}
            msg = ((res.get('message') or {}).get('text') or '').strip()
            short_desc = ((rule_meta.get('shortDescription') or {}).get('text') or '').strip()
            full_desc = ((rule_meta.get('fullDescription') or {}).get('text') or '').strip()

            artifact_uri = ''
            locations = res.get('locations') or []
            if locations and isinstance(locations[0], dict):
                phys = locations[0].get('physicalLocation') or {}
                artifact_uri = ((phys.get('artifactLocation') or {}).get('uri') or '').strip()

            cve_id = _normalize_cve([rule_id, msg, short_desc, props.get('tags')])
            raw_sev = props.get('severity') or _sarif_level_map.get(str(res.get('level') or '').lower())
            raw_cvss = props.get('security-severity') or props.get('cvss')

            rows.append(_normalize_mapping({
                'cve_id': cve_id,
                'title': short_desc or rule_meta.get('name') or rule_id or msg[:120],
                'asset': artifact_uri,
                'severity': raw_sev,
                'cvss': raw_cvss,
                'description': full_desc or short_desc,
                'evidence': msg,
            }))
    return rows


def _zap_risk_to_severity_cvss(riskcode, riskdesc, cweid=None):
    code = str(riskcode or '').strip()
    cwe_int = None
    try:
        cwe_int = int(str(cweid or '').strip())
    except ValueError:
        cwe_int = None

    if code == '3' or 'high' in str(riskdesc or '').lower():
        if cwe_int in _ZAP_CRITICAL_CWES:
            return 'critical', '9.1'
        return 'high', '7.8'
    if code == '2' or 'medium' in str(riskdesc or '').lower():
        return 'medium', '5.3'
    if code == '1' or 'low' in str(riskdesc or '').lower():
        return 'low', '2.5'
    return 'none', '0.0'


def _parse_zap_site_host(site_name, host_attr, port_attr, ssl_attr):
    parsed = urlparse(site_name or '')
    host_str = (host_attr or parsed.hostname or site_name or '').strip()
    port_str = str(port_attr or parsed.port or ('443' if str(ssl_attr).lower() == 'true' or parsed.scheme == 'https' else '80')).strip()
    ip_val = valid_ip(host_str)
    scheme = 'https' if str(ssl_attr).lower() == 'true' or parsed.scheme == 'https' else 'http'
    proto_port = f'{port_str}/tcp ({scheme})'
    return {
        'name': host_str[:200],
        'ip': ip_val or '',
        'hostname': '' if ip_val else host_str.split('.')[0][:200],
        'fqdn': '' if ip_val else host_str[:300],
        'asset_type': 'software',
        'os_family': 'other',
        'os_version': '',
        'open_ports': [proto_port] if port_str else [],
        'is_web_app': True,
        'scanner': 'OWASP ZAP',
    }, host_str, port_str


def _parse_zap_json_full(data):
    hosts = []
    rows = []
    seen_hosts = set()
    for site in data.get('site') or []:
        if not isinstance(site, dict):
            continue
        site_name = site.get('@name') or site.get('name') or ''
        host_attr = site.get('@host') or site.get('host') or ''
        port_attr = site.get('@port') or site.get('port') or ''
        ssl_attr = site.get('@ssl') or site.get('ssl') or ''
        host_dict, target_key, port_str = _parse_zap_site_host(site_name, host_attr, port_attr, ssl_attr)
        if target_key and target_key.lower() not in seen_hosts:
            seen_hosts.add(target_key.lower())
            hosts.append(host_dict)

        for alert in site.get('alerts') or []:
            if len(rows) >= MAX_SCAN_ROWS:
                raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')
            if not isinstance(alert, dict):
                continue
            title = (alert.get('alert') or alert.get('name') or '').strip()
            cweid = alert.get('cweid') or ''
            sev, cvss = _zap_risk_to_severity_cvss(alert.get('riskcode'), alert.get('riskdesc'), cweid)
            if sev == 'none':
                continue
            desc = _strip_html(alert.get('desc'))
            sol = _strip_html(alert.get('solution'))
            instances = alert.get('instances') or []
            ev_parts = []
            if cweid and str(cweid) != '-1':
                ev_parts.append(f'CWE-{cweid}')
            for inst in instances[:3]:
                if isinstance(inst, dict) and inst.get('uri'):
                    method = inst.get('method') or 'GET'
                    param = f" param={inst.get('param')}" if inst.get('param') else ''
                    ev_parts.append(f"{method} {inst['uri']}{param}")
            rows.append(_normalize_mapping({
                'cve_id': _normalize_cve([title, desc, alert.get('reference')]),
                'title': title,
                'asset': target_key,
                'port': f'{port_str}/tcp' if port_str else '',
                'severity': sev,
                'cvss': cvss,
                'description': desc,
                'solution': sol,
                'evidence': ' | '.join(ev_parts),
            }))
    return {'scanner': 'OWASP ZAP', 'hosts': hosts, 'findings': rows}


def parse_scanner_json(text):
    """Parse JSON scanner output (flat list, wrapped list, Trivy, SARIF 2.1.0, or OWASP ZAP)."""
    data = json.loads(text)
    if isinstance(data, dict):
        if 'runs' in data and isinstance(data.get('runs'), list):
            return _parse_sarif_json(data)
        if 'Results' in data and isinstance(data.get('Results'), list):
            return _parse_trivy_json(data)
        if 'site' in data and isinstance(data.get('site'), list):
            return _parse_zap_json_full(data)['findings']
        for key in ('findings', 'vulnerabilities', 'results'):
            if key in data and isinstance(data[key], list):
                if len(data[key]) > MAX_SCAN_ROWS:
                    raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')
                return [_normalize_mapping(item) for item in data[key]]
        raise ValueError(
            'Unrecognized JSON structure. Expected a list of findings, '
            'OWASP ZAP JSON ("site"), Trivy JSON ("Results"), or SARIF 2.1.0 ("runs").'
        )
    if isinstance(data, list):
        if len(data) > MAX_SCAN_ROWS:
            raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')
        return [_normalize_mapping(item) for item in data]
    raise ValueError('JSON root must be an array of findings or a recognized report object.')


def _parse_xml_safe(text: str):
    """Parse XML safely while blocking XXE DTD and ENTITY declarations."""
    if not text or not text.strip():
        raise ValueError('XML file is empty.')
    if _XXE_RE.search(text):
        raise ValueError('XML DOCTYPE and ENTITY declarations are blocked for security.')
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f'Invalid XML syntax: {exc}') from exc


def _xml_text(elem, path: str, default: str = '') -> str:
    node = elem.find(path)
    if node is None or node.text is None:
        return default
    return node.text.strip()


def _parse_nmap_xml(root):
    hosts = []
    findings = []

    for host_el in root.findall('host'):
        status_el = host_el.find('status')
        if status_el is not None and status_el.get('state') not in (None, 'up'):
            continue

        ip_val = ''
        mac_val = ''
        for addr in host_el.findall('address'):
            atype = (addr.get('addrtype') or '').lower()
            if atype in ('ipv4', 'ipv6') and not ip_val:
                ip_val = (addr.get('addr') or '').strip()
            elif atype == 'mac' and not mac_val:
                mac_val = (addr.get('addr') or '').strip()

        fqdn_val = ''
        hostname_val = ''
        for hn in host_el.findall('./hostnames/hostname'):
            hname = (hn.get('name') or '').strip()
            if hname:
                if '.' in hname and not fqdn_val:
                    fqdn_val = hname
                if not hostname_val:
                    hostname_val = hname.split('.')[0]

        os_version = ''
        best_acc = -1
        for osmatch in host_el.findall('./os/osmatch'):
            try:
                acc = int(osmatch.get('accuracy') or 0)
            except ValueError:
                acc = 0
            if acc >= best_acc and osmatch.get('name'):
                best_acc = acc
                os_version = osmatch.get('name').strip()

        target_key = ip_val or fqdn_val or hostname_val
        if not target_key:
            continue

        open_ports = []
        script_covered_ports = set()

        for port_el in host_el.findall('./ports/port'):
            state_el = port_el.find('state')
            if state_el is None or state_el.get('state') != 'open':
                continue
            portid = (port_el.get('portid') or '').strip()
            proto = (port_el.get('protocol') or 'tcp').strip().lower()
            svc_el = port_el.find('service')
            svc_name = (svc_el.get('name') or '') if svc_el is not None else ''
            svc_prod = (svc_el.get('product') or '') if svc_el is not None else ''
            svc_ver = (svc_el.get('version') or '') if svc_el is not None else ''
            svc_label = ' '.join(filter(None, [svc_name, svc_prod, svc_ver])).strip()
            port_token = f'{portid}/{proto}'
            open_ports.append(f'{port_token} ({svc_label})' if svc_label else port_token)

            for scr in port_el.findall('script'):
                if len(findings) >= MAX_SCAN_ROWS:
                    raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')
                parsed_script = _nmap_script_to_finding(scr, target_key, port_token)
                if parsed_script:
                    script_covered_ports.add(portid)
                    findings.append(parsed_script)

            try:
                pnum = int(portid)
            except ValueError:
                pnum = None
            if pnum in _RISKY_NMAP_PORTS and portid not in script_covered_ports:
                if len(findings) >= MAX_SCAN_ROWS:
                    raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')
                r_title, r_sev, r_cvss, r_sol = _RISKY_NMAP_PORTS[pnum]
                findings.append(_normalize_mapping({
                    'title': f'{r_title} ({port_token})',
                    'asset': target_key,
                    'port': port_token,
                    'severity': r_sev,
                    'cvss': r_cvss,
                    'description': f'Nmap detected open port {port_token} ({svc_label or "unknown service"}) exposing sensitive/cleartext protocol.',
                    'solution': r_sol,
                    'evidence': f'Open port {port_token}: {svc_label or "open"}',
                }))

        for scr in host_el.findall('./hostscript/script'):
            if len(findings) >= MAX_SCAN_ROWS:
                raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')
            parsed_script = _nmap_script_to_finding(scr, target_key, '')
            if parsed_script:
                findings.append(parsed_script)

        hosts.append({
            'name': (fqdn_val or hostname_val or ip_val)[:200],
            'ip': valid_ip(ip_val) or '',
            'hostname': hostname_val[:200],
            'fqdn': fqdn_val[:300],
            'os_version': os_version[:100],
            'os_family': infer_os_family(os_version),
            'asset_type': infer_asset_type(os_version, open_ports),
            'open_ports': open_ports,
            'mac_address': mac_val,
            'scanner': 'Nmap',
        })

    return {'scanner': 'Nmap', 'hosts': hosts, 'findings': findings}


def _nmap_script_to_finding(script_el, target_key: str, port_token: str):
    sid = (script_el.get('id') or '').strip()
    output = (script_el.get('output') or '').strip()
    if not output:
        return None
    cve_id = _normalize_cve(output)
    is_vuln = (
        'VULNERABLE' in output.upper()
        or bool(cve_id)
        or 'vuln' in sid.lower()
    )
    if not is_vuln or 'NOT VULNERABLE' in output.upper():
        return None
    cvss_match = _CVSS_IN_TEXT_RE.search(output)
    raw_cvss = cvss_match.group(1) if cvss_match else None
    sev = _normalize_severity(None, cvss=raw_cvss) if raw_cvss else ('high' if cve_id else 'medium')
    if 'CRITICAL' in output.upper() and not raw_cvss:
        sev = 'critical'
    first_line = next((line.strip(' |_') for line in output.splitlines() if line.strip(' |_')), sid)
    title = f'{sid}: {first_line}' if sid else first_line
    return _normalize_mapping({
        'cve_id': cve_id,
        'title': title[:500],
        'asset': target_key,
        'port': port_token,
        'severity': sev,
        'cvss': raw_cvss,
        'description': output[:1500],
        'solution': f'Remediate vulnerability flagged by Nmap NSE script {sid}.',
        'evidence': output[:1500],
    })


def _parse_openvas_tags(tags_text: str) -> dict:
    out = {}
    for chunk in (tags_text or '').split('|'):
        if '=' in chunk:
            k, v = chunk.split('=', 1)
            out[k.strip().lower()] = v.strip()
    return out


def _parse_openvas_xml(root):
    hosts_map = {}

    def _ensure_host(ip_or_host):
        key = (ip_or_host or '').strip()
        if not key:
            return None
        if key not in hosts_map:
            ip_val = valid_ip(key)
            hosts_map[key] = {
                'name': key[:200],
                'ip': ip_val or '',
                'hostname': '' if ip_val else key.split('.')[0][:200],
                'fqdn': '' if ip_val else key[:300],
                'os_version': '',
                'os_family': 'other',
                'asset_type': 'hardware',
                'open_ports': [],
                'scanner': 'OpenVAS',
            }
        return hosts_map[key]

    # Host inventory blocks inside OpenVAS report
    for host_el in root.findall('.//host'):
        ip_text = _xml_text(host_el, 'ip') or (host_el.text.strip() if host_el.text and len(list(host_el)) == 0 else '')
        if not ip_text:
            continue
        entry = _ensure_host(ip_text)
        if not entry:
            continue
        hname = _xml_text(host_el, 'hostname')
        if hname:
            if '.' in hname:
                entry['fqdn'] = hname[:300]
            entry['hostname'] = hname.split('.')[0][:200]
            entry['name'] = hname[:200]
        for detail in host_el.findall('detail'):
            dname = _xml_text(detail, 'name').lower()
            dval = _xml_text(detail, 'value')
            if not dval:
                continue
            if dname == 'best_os_txt' and not entry['os_version']:
                entry['os_version'] = dval[:100]
                entry['os_family'] = infer_os_family(dval)
                entry['asset_type'] = infer_asset_type(dval, entry['open_ports'])
            elif dname in ('hostname', 'dns') and not entry['hostname']:
                entry['fqdn'] = dval[:300]
                entry['hostname'] = dval.split('.')[0][:200]
                entry['name'] = dval[:200]

    for port_el in root.findall('.//ports/port'):
        host_txt = _xml_text(port_el, 'host')
        if not host_txt and port_el.text:
            port_txt = port_el.text.strip()
        else:
            port_txt = (port_el.get('id') or '').strip()
        if host_txt and port_txt and host_txt in hosts_map:
            if port_txt not in hosts_map[host_txt]['open_ports']:
                hosts_map[host_txt]['open_ports'].append(port_txt)

    findings = []
    for res in root.findall('.//result'):
        host_el = res.find('host')
        host_txt = ''
        if host_el is not None:
            host_txt = _xml_text(host_el, 'ip') or (host_el.text or '').strip()
            h_entry = _ensure_host(host_txt)
            h_alt = _xml_text(host_el, 'hostname')
            if h_entry and h_alt and not h_entry['hostname']:
                h_entry['fqdn'] = h_alt[:300]
                h_entry['hostname'] = h_alt.split('.')[0][:200]
                h_entry['name'] = h_alt[:200]
        port_txt = _xml_text(res, 'port')
        if host_txt in hosts_map and port_txt and not port_txt.startswith('general/'):
            if port_txt not in hosts_map[host_txt]['open_ports']:
                hosts_map[host_txt]['open_ports'].append(port_txt)

        threat = _xml_text(res, 'threat')
        raw_sev_num = _xml_text(res, 'severity')
        try:
            if threat.lower() == 'log' or (raw_sev_num and float(raw_sev_num) <= 0.0):
                continue
        except ValueError:
            pass

        if len(findings) >= MAX_SCAN_ROWS:
            raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')

        nvt = res.find('nvt')
        nvt_name = _xml_text(nvt, 'name') if nvt is not None else ''
        title = _xml_text(res, 'name') or nvt_name
        tags = _parse_openvas_tags(_xml_text(nvt, 'tags') if nvt is not None else '')

        cves = []
        if nvt is not None:
            for ref in nvt.findall('.//refs/ref'):
                if (ref.get('type') or '').lower() == 'cve' and ref.get('id'):
                    cves.append(ref.get('id'))
            legacy_cve = _xml_text(nvt, 'cve')
            if legacy_cve and legacy_cve.upper() != 'NOCVE':
                cves.append(legacy_cve)

        cvss = raw_sev_num or (_xml_text(nvt, 'cvss_base') if nvt is not None else '')
        sev = _normalize_severity(threat or None, cvss=cvss or None)
        findings.append(_normalize_mapping({
            'cve_id': _normalize_cve(cves or [title]),
            'title': title,
            'asset': host_txt,
            'port': port_txt,
            'severity': sev,
            'cvss': cvss,
            'description': tags.get('summary') or _xml_text(res, 'description'),
            'solution': tags.get('solution') or _xml_text(res, 'solution'),
            'evidence': _xml_text(res, 'description'),
            'discovered_date': _xml_text(res, 'creation_time') or _xml_text(res, 'modification_time'),
        }))

    return {'scanner': 'OpenVAS', 'hosts': list(hosts_map.values()), 'findings': findings}


def _parse_nessus_xml(root):
    hosts = []
    findings = []

    for rhost in root.findall('.//ReportHost'):
        host_attr = (rhost.get('name') or '').strip()
        props = {}
        for tag in rhost.findall('./HostProperties/tag'):
            if tag.get('name') and tag.text:
                props[tag.get('name').strip().lower()] = tag.text.strip()

        ip_val = valid_ip(props.get('host-ip')) or valid_ip(host_attr) or ''
        fqdn_val = props.get('host-fqdn') or (host_attr if not valid_ip(host_attr) and '.' in host_attr else '')
        hostname_val = props.get('netbios-name') or (fqdn_val.split('.')[0] if fqdn_val else ('' if valid_ip(host_attr) else host_attr))
        os_ver = props.get('operating-system') or ''
        target_key = ip_val or fqdn_val or hostname_val or host_attr
        open_ports = []

        for item in rhost.findall('ReportItem'):
            port = (item.get('port') or '').strip()
            proto = (item.get('protocol') or 'tcp').strip().lower()
            svc = (item.get('svc_name') or '').strip()
            port_token = f'{port}/{proto}' if port and port != '0' else ''
            if port_token:
                label = f'{port_token} ({svc})' if svc and svc != 'general' else port_token
                if label not in open_ports:
                    open_ports.append(label)

            raw_sev = (item.get('severity') or '0').strip()
            risk_factor = _xml_text(item, 'risk_factor')
            if raw_sev == '0' or risk_factor.lower() == 'none':
                continue

            if len(findings) >= MAX_SCAN_ROWS:
                raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')

            cvss = (
                _xml_text(item, 'cvss3_base_score')
                or _xml_text(item, 'cvss_base_score')
            )
            cves = [el.text.strip() for el in item.findall('cve') if el.text]
            cwe = _xml_text(item, 'cwe')
            ev = _xml_text(item, 'plugin_output')
            if cwe and f'CWE-{cwe}' not in ev:
                ev = f'CWE-{cwe} | {ev}'.strip(' |')

            findings.append(_normalize_mapping({
                'cve_id': _normalize_cve(cves or [item.get('pluginName')]),
                'title': item.get('pluginName') or _xml_text(item, 'plugin_name'),
                'asset': target_key,
                'port': port_token,
                'severity': risk_factor or raw_sev,
                'cvss': cvss,
                'description': _xml_text(item, 'description') or _xml_text(item, 'synopsis'),
                'solution': _xml_text(item, 'solution'),
                'evidence': ev,
            }))

        if target_key:
            hosts.append({
                'name': (fqdn_val or hostname_val or ip_val or target_key)[:200],
                'ip': ip_val,
                'hostname': (hostname_val or '')[:200],
                'fqdn': (fqdn_val or '')[:300],
                'os_version': os_ver[:100],
                'os_family': infer_os_family(os_ver),
                'asset_type': infer_asset_type(os_ver, open_ports),
                'open_ports': open_ports,
                'mac_address': props.get('mac-address', ''),
                'scanner': 'Nessus',
            })

    return {'scanner': 'Nessus', 'hosts': hosts, 'findings': findings}


def _parse_zap_xml(root):
    hosts = []
    findings = []
    seen_hosts = set()

    for site in root.findall('.//site'):
        host_dict, target_key, port_str = _parse_zap_site_host(
            site.get('name', ''),
            site.get('host', ''),
            site.get('port', ''),
            site.get('ssl', ''),
        )
        if target_key and target_key.lower() not in seen_hosts:
            seen_hosts.add(target_key.lower())
            hosts.append(host_dict)

        for alert in site.findall('./alerts/alertitem'):
            if len(findings) >= MAX_SCAN_ROWS:
                raise ValueError(f'Scan exceeds the maximum of {MAX_SCAN_ROWS} rows.')
            title = _xml_text(alert, 'alert') or _xml_text(alert, 'name')
            cweid = _xml_text(alert, 'cweid')
            sev, cvss = _zap_risk_to_severity_cvss(
                _xml_text(alert, 'riskcode'),
                _xml_text(alert, 'riskdesc'),
                cweid,
            )
            if sev == 'none':
                continue
            desc = _strip_html(_xml_text(alert, 'desc'))
            sol = _strip_html(_xml_text(alert, 'solution'))
            ev_parts = []
            if cweid and cweid != '-1':
                ev_parts.append(f'CWE-{cweid}')
            for inst in alert.findall('./instances/instance')[:3]:
                uri = _xml_text(inst, 'uri')
                method = _xml_text(inst, 'method') or 'GET'
                if uri:
                    ev_parts.append(f'{method} {uri}')

            findings.append(_normalize_mapping({
                'cve_id': _normalize_cve([title, desc, _xml_text(alert, 'reference')]),
                'title': title,
                'asset': target_key,
                'port': f'{port_str}/tcp' if port_str else '',
                'severity': sev,
                'cvss': cvss,
                'description': desc,
                'solution': sol,
                'evidence': ' | '.join(ev_parts),
            }))

    return {'scanner': 'OWASP ZAP', 'hosts': hosts, 'findings': findings}


def parse_scanner_xml(text):
    """Parse XXE-safe native XML output from Nmap, OpenVAS, Nessus, or OWASP ZAP."""
    root = _parse_xml_safe(text)
    tag = root.tag.split('}')[-1].lower()
    if tag == 'nmaprun':
        return _parse_nmap_xml(root)
    if tag in ('report', 'get_reports_response'):
        return _parse_openvas_xml(root)
    if tag == 'nessusclientdata_v2':
        return _parse_nessus_xml(root)
    if tag == 'owaspzapreport':
        return _parse_zap_xml(root)
    raise ValueError(
        'Unrecognized XML root tag. Supported XML exports: '
        'Nmap (<nmaprun>), OpenVAS (<report>), Nessus (.nessus <NessusClientData_v2>), '
        'and OWASP ZAP (<OWASPZAPReport>).'
    )


def _hosts_from_findings(rows, scanner_name):
    hosts = []
    seen = set()
    for row in rows:
        target = (row.get('asset') or '').strip()
        if not target or target.lower() in seen:
            continue
        seen.add(target.lower())
        ip_val = valid_ip(target)
        hosts.append({
            'name': target[:200],
            'ip': ip_val or '',
            'hostname': '' if ip_val else target.split('.')[0][:200],
            'fqdn': '' if ip_val or '.' not in target else target[:300],
            'os_version': '',
            'os_family': 'other',
            'asset_type': 'hardware',
            'open_ports': [row['port']] if row.get('port') else [],
            'scanner': scanner_name,
        })
    return hosts


def parse_scanner_payload(text, fmt, scanner_label=''):
    """Parse raw scanner file content into ``{'scanner', 'hosts', 'findings'}``."""
    if fmt == 'xml':
        return parse_scanner_xml(text)

    if fmt == 'json':
        data = json.loads(text)
        if isinstance(data, dict) and 'site' in data and isinstance(data.get('site'), list):
            return _parse_zap_json_full(data)
        findings = parse_scanner_json(text)
        inferred = scanner_label or (
            'Trivy' if isinstance(data, dict) and 'Results' in data
            else ('SARIF' if isinstance(data, dict) and 'runs' in data else 'JSON')
        )
        return {
            'scanner': inferred,
            'hosts': _hosts_from_findings(findings, inferred),
            'findings': findings,
        }

    if fmt == 'csv':
        findings = parse_scanner_csv(text)
        inferred = scanner_label or 'CSV'
        return {
            'scanner': inferred,
            'hosts': _hosts_from_findings(findings, inferred),
            'findings': findings,
        }

    raise ValueError(f'Unsupported scanner format: {fmt}')


def _build_asset_index(user, organization=None):
    """Build case-insensitive lookup table restricted to assets the user can edit."""
    qs = Asset.objects.filter(is_active=True)
    if organization is not None:
        qs = qs.filter(organization=organization)
    writable = writable_queryset(qs, user, organization=organization).select_related('owner_dept')
    index = {}
    allowed_pks = set()
    for asset in writable:
        allowed_pks.add(asset.pk)
        for candidate in (asset.asset_id, asset.ip_address, asset.hostname, asset.fqdn, asset.name):
            key = str(candidate or '').strip().lower()
            if key and key not in index:
                index[key] = asset
    return index, allowed_pks


def _resolve_asset(target, index, allowed_pks, default_asset):
    key = (target or '').strip().lower()
    if key:
        return index.get(key)
    if default_asset is not None and default_asset.pk in allowed_pks:
        return default_asset
    return None


def _get_or_create_vulnerability(row, user):
    cve_id = row['cve_id']
    if cve_id:
        existing = Vulnerability.objects.filter(cve_id__iexact=cve_id).first()
        if existing is not None:
            return existing
        return Vulnerability.objects.create(
            cve_id=cve_id,
            title=(row['title'] or cve_id)[:500],
            description=row['description'],
            cvss_score=row['cvss_score'],
            cvss_severity=row['severity'],
            source='scanner',
            created_by=user,
            updated_by=user,
        )

    title = (row['title'] or '')[:500]
    existing = Vulnerability.objects.filter(
        cve_id__isnull=True, title__iexact=title, source='scanner',
    ).first()
    if existing is not None:
        return existing
    return Vulnerability.objects.create(
        cve_id=None,
        title=title,
        description=row['description'],
        cvss_score=row['cvss_score'],
        cvss_severity=row['severity'],
        source='scanner',
        created_by=user,
        updated_by=user,
    )


def import_scanner_upload(
    uploaded_file,
    user,
    *,
    default_asset=None,
    scanner_label='',
    owner_dept=None,
    organization=None,
    auto_create_assets=False,
    auto_create_risks=False,
    auto_update_compliance=False,
    auto_create_tickets=False,
    record_history=True,
):
    """Validate, parse, import, and correlate a scanner output across GRC modules."""
    if uploaded_file is None:
        return {'error': 'Choose a .xml, .nessus, .json, .sarif, or .csv scanner file first.'}

    filename = (getattr(uploaded_file, 'name', '') or '')
    lower_name = filename.lower()
    if uploaded_file.size > MAX_SCAN_UPLOAD_BYTES:
        return {'error': 'File exceeds the 5 MB limit.'}

    if lower_name.endswith('.csv'):
        fmt = 'csv'
    elif lower_name.endswith(('.json', '.sarif')):
        fmt = 'json'
    elif lower_name.endswith(('.xml', '.nessus')):
        fmt = 'xml'
    else:
        return {'error': 'Supported formats: .xml (Nmap/OpenVAS/ZAP), .nessus, .json (ZAP/Trivy/SARIF), or .csv.'}

    try:
        raw_bytes = uploaded_file.read()
        if len(raw_bytes) > MAX_SCAN_UPLOAD_BYTES:
            return {'error': 'File exceeds the 5 MB limit.'}
        text = raw_bytes.decode('utf-8-sig')
    except UnicodeDecodeError as exc:
        return {'error': f'File must be UTF-8 encoded: {exc}'}

    try:
        payload = parse_scanner_payload(text, fmt, scanner_label=scanner_label)
    except (ValueError, csv.Error, json.JSONDecodeError) as exc:
        return {'error': f'Could not parse {fmt.upper()} scan output: {exc}'}

    detected_scanner = payload['scanner']
    effective_label = (scanner_label or '').strip() or (
        detected_scanner if detected_scanner not in ('CSV', 'JSON') else ''
    )
    hosts = payload['hosts']
    rows = payload['findings']

    if organization is None:
        from core.tenancy import get_current_organization
        organization = get_current_organization()

    try:
        target_dept = resolve_target_department(user, organization=organization, requested_dept=owner_dept)
    except ValueError as exc:
        return {'error': str(exc)}

    asset_index, allowed_pks = _build_asset_index(user, organization=organization)
    if default_asset is not None and default_asset.pk not in allowed_pks:
        default_asset = None

    pre_existing_risk_finding_ids = set(
        Risk.objects.filter(source_finding__asset_id__in=allowed_pks)
        .values_list('source_finding_id', flat=True)
    ) if allowed_pks else set()

    # Stage 1: Asset Discovery & Enrichment
    assets_created_list, assets_updated_list, host_errors = upsert_discovered_assets(
        hosts,
        rows,
        user,
        organization,
        target_dept,
        asset_index,
        allowed_pks,
        auto_create=auto_create_assets,
    )

    created = 0
    updated = 0
    skipped = 0
    errors = list(host_errors)
    imported_findings = []

    # Stage 2: Vulnerability & Finding Ingestion
    for idx, row in enumerate(rows, start=1):
        if not row['cve_id'] and not row['title']:
            skipped += 1
            errors.append(f'Row {idx}: missing both CVE ID and vulnerability title.')
            continue

        asset = _resolve_asset(row['asset'], asset_index, allowed_pks, default_asset)
        if asset is None:
            skipped += 1
            target_label = row['asset'] or '(blank)'
            errors.append(f'Row {idx}: no writable asset matched "{target_label}".')
            continue

        evidence = row['evidence']
        if effective_label:
            prefix = f'[Scanner: {effective_label}]'
            if evidence and not evidence.startswith(prefix):
                evidence = f'{prefix} {evidence}'
            elif not evidence:
                evidence = prefix

        try:
            with transaction.atomic():
                vuln = _get_or_create_vulnerability(row, user)
                existing = Finding.objects.filter(
                    vulnerability=vuln, asset=asset, port=row['port'],
                ).first()
                if existing is None:
                    finding = Finding.objects.create(
                        vulnerability=vuln,
                        asset=asset,
                        owner_dept=asset.owner_dept,
                        organization=asset.organization or organization,
                        port=row['port'],
                        evidence=evidence,
                        solution=row['solution'],
                        discovered_date=row['discovered_date'],
                        status=row['status'],
                        created_by=user,
                        updated_by=user,
                    )
                    created += 1
                    imported_findings.append({'finding': finding, 'is_new': True})
                else:
                    if evidence and evidence != existing.evidence:
                        existing.evidence = evidence
                    if row['solution'] and row['solution'] != existing.solution:
                        existing.solution = row['solution']
                    existing.updated_by = user
                    existing.save()
                    updated += 1
                    imported_findings.append({'finding': existing, 'is_new': False})
        except Exception as exc:
            skipped += 1
            errors.append(f'Row {idx}: {exc}')

    # Stage 3: Risk Register Cascade
    risks_created = 0
    risks_updated = 0
    raised_risks = []
    if auto_create_risks and imported_findings:
        risks_created, risks_updated, raised_risks = sync_scan_risks(
            imported_findings,
            user,
            effective_label or detected_scanner,
            pre_existing_finding_risk_ids=pre_existing_risk_finding_ids,
        )

    # Stage 4: Compliance & Control Auto-Update
    compliance_result = {
        'compliance_items_updated': 0,
        'assessments_created': 0,
        'controls_flagged': 0,
        'impacted_compliance': [],
        'flagged_controls': [],
    }
    if auto_update_compliance and (imported_findings or hosts):
        compliance_result = sync_scan_compliance(
            imported_findings,
            hosts,
            user,
            organization,
            target_dept,
            effective_label or detected_scanner,
        )

    # Stage 5: Optional Remediation Tickets
    tickets_created = 0
    created_tickets = []
    if auto_create_tickets and imported_findings:
        tickets_created, created_tickets = sync_scan_tickets(
            imported_findings,
            user,
            effective_label or detected_scanner,
        )

    # Stage 6: Persist ScanImport History
    scan_import_id = None
    summary_payload = {
        'assets_created': assets_created_list[:50],
        'assets_updated': assets_updated_list[:50],
        'raised_risks': raised_risks[:50],
        'impacted_compliance': compliance_result['impacted_compliance'][:50],
        'flagged_controls': compliance_result['flagged_controls'][:50],
        'created_tickets': created_tickets[:50],
    }
    if record_history and target_dept is not None and getattr(user, 'is_authenticated', False):
        scan_rec = ScanImport.objects.create(
            organization=organization,
            owner_dept=target_dept,
            uploaded_by=user,
            filename=filename[:255] or 'upload',
            scanner_type=(effective_label or detected_scanner)[:40],
            file_format=fmt.upper(),
            hosts_discovered=len(hosts),
            assets_created=len(assets_created_list),
            assets_updated=len(assets_updated_list),
            findings_created=created,
            findings_updated=updated,
            risks_created=risks_created,
            risks_updated=risks_updated,
            compliance_items_updated=compliance_result['compliance_items_updated'],
            controls_flagged=compliance_result['controls_flagged'],
            tickets_created=tickets_created,
            summary_data=summary_payload,
        )
        scan_import_id = scan_rec.pk

    return {
        'format': fmt.upper(),
        'scanner': effective_label or detected_scanner,
        'total_rows': len(rows),
        'created': created,
        'updated': updated,
        'skipped': skipped,
        'errors': errors[:50],
        'error_count': len(errors),
        'hosts_discovered': len(hosts),
        'assets_created': len(assets_created_list),
        'assets_updated': len(assets_updated_list),
        'discovered_assets': assets_created_list + assets_updated_list,
        'assets_created_list': assets_created_list,
        'assets_updated_list': assets_updated_list,
        'risks_created': risks_created,
        'risks_updated': risks_updated,
        'raised_risks': raised_risks,
        'compliance_items_updated': compliance_result['compliance_items_updated'],
        'assessments_created': compliance_result['assessments_created'],
        'controls_flagged': compliance_result['controls_flagged'],
        'impacted_compliance': compliance_result['impacted_compliance'],
        'flagged_controls': compliance_result['flagged_controls'],
        'tickets_created': tickets_created,
        'created_tickets': created_tickets,
        'scan_import_id': scan_import_id,
    }
