"""Generate and email the scheduled monthly executive PDF board-report pack.

Designed to run monthly via cron (safe to run daily as well because the 27-day
cooldown window prevents duplicate monthly sends unless ``--force`` is given):

    docker compose exec -T web python manage.py send_board_report
"""
import re
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import CommandError
from django.utils import timezone

from core.emails import email_for, email_pref_allows, send_board_report_email
from core.executive_report import build_executive_report
from core.management.base import LoggedCommand
from core.models import OrganisationProfile
from core.reports import render_pdf_bytes

MONTHLY_COOLDOWN_DAYS = 27


def _is_monthly_due(org, now, force):
    if force:
        return True
    last = getattr(org, 'last_board_report_sent_at', None)
    if last is None:
        return True
    return (now - last) >= timedelta(days=MONTHLY_COOLDOWN_DAYS)


def _split_addresses(raw):
    if not raw:
        return []
    return [addr.strip() for addr in re.split(r'[,;\n\r]+', str(raw)) if addr.strip()]


def resolve_board_recipients(org, explicit_to=None):
    """Resolve deduplicated board report recipient addresses."""
    if explicit_to:
        candidates = []
        for entry in explicit_to:
            candidates.extend(_split_addresses(entry))
        return list(dict.fromkeys(candidates))

    candidates = []
    for user_obj in (org.executive_sponsor, org.security_committee_chair):
        if user_obj and getattr(user_obj, 'is_active', False):
            addr = email_for(user_obj)
            if addr:
                candidates.append(addr)

    candidates.extend(_split_addresses(org.board_report_recipients))
    candidates.extend(
        a.strip() for a in getattr(settings, 'BOARD_REPORT_RECIPIENTS', []) if a.strip()
    )

    addresses = list(dict.fromkeys(candidates))
    if addresses:
        return addresses

    # Fallback: opted-in active org admins (or legacy superusers) with email addresses.
    User = get_user_model()
    fallback = []
    tenant_org = getattr(org, 'organization', None)
    if tenant_org is not None:
        from core.tenancy import organization_users_queryset

        candidates_qs = organization_users_queryset(
            tenant_org,
            User.objects.filter(is_active=True, role=User.ROLE_ORG_ADMIN),
        ).select_related('preference').order_by('pk')
    else:
        candidates_qs = User.objects.filter(
            is_active=True, role=User.ROLE_ORG_ADMIN
        ).select_related('preference').order_by('pk')
    for oa in candidates_qs:
        if email_pref_allows(oa):
            fallback.append(email_for(oa))
    return list(dict.fromkeys(fallback))


class Command(LoggedCommand):
    help = 'Generate the monthly executive PDF report and email it to board recipients.'

    def add_arguments(self, parser):
        parser.add_argument('--force', action='store_true',
                            help='Send regardless of enabled switch or monthly window.')
        parser.add_argument('--org-id', type=int, default=None,
                            help='Organization ID whose board report pack should be generated.')
        parser.add_argument('--to', nargs='*',
                            help='Explicit recipient email address(es) to override defaults.')
        parser.add_argument('--dry-run', action='store_true',
                            help='Render report and show recipients without emailing.')

    def handle(self, *args, **options):
        from core.models import Organization
        from core.tenancy import organization_users_queryset, set_current_organization

        now = timezone.now()
        today = timezone.localdate()
        force = bool(options.get('force'))
        dry_run = bool(options.get('dry_run'))
        org_id = options.get('org_id')
        tenant_org = None
        if org_id:
            tenant_org = Organization.objects.filter(pk=org_id).first()
            if tenant_org is None:
                raise CommandError(f'Organization #{org_id} does not exist.')
            org = OrganisationProfile.get(organization=tenant_org)
        else:
            org = OrganisationProfile.get()
            tenant_org = getattr(org, 'organization', None)

        if not org.board_report_enabled and not force:
            self.record_counts(sent=0, skipped_disabled=1, skipped_window=0, skipped_no_recipients=0)
            self.stdout.write('Board report pack is disabled in Organisation Profile.')
            return

        if not _is_monthly_due(org, now, force):
            self.record_counts(sent=0, skipped_disabled=0, skipped_window=1, skipped_no_recipients=0)
            self.stdout.write('Monthly board report already sent within the current cycle.')
            return

        recipients = resolve_board_recipients(org, options.get('to'))
        if not recipients:
            self.record_counts(sent=0, skipped_disabled=0, skipped_window=0, skipped_no_recipients=1)
            self.stdout.write(self.style.WARNING('No board report recipients configured.'))
            return

        User = get_user_model()
        if tenant_org is not None:
            org_users = organization_users_queryset(tenant_org, User.objects.filter(is_active=True))
            report_user = (
                org_users.filter(role=User.ROLE_ORG_ADMIN).order_by('pk').first()
                or org_users.filter(role=User.ROLE_LEAD_AUDITOR).order_by('pk').first()
            )
        else:
            report_user = (
                User.objects.filter(is_active=True, role=User.ROLE_ORG_ADMIN).order_by('pk').first()
                or User.objects.filter(is_active=True, role=User.ROLE_LEAD_AUDITOR).order_by('pk').first()
                or User.objects.filter(is_active=True, is_superuser=False).order_by('pk').first()
            )
        if report_user is None:
            raise CommandError('No active Organization Admin or Lead Auditor available to generate the board report.')

        prev_org = None
        if tenant_org is not None:
            from core.tenancy import get_current_organization
            prev_org = get_current_organization()
            set_current_organization(tenant_org)
        try:
            report_data = build_executive_report(report_user)
        finally:
            if tenant_org is not None:
                set_current_organization(prev_org)
        pdf_bytes = render_pdf_bytes(
            'reports/executive_report.html',
            report_data,
            generated_by=report_user,
        )
        period_label = today.strftime('%B %Y')
        filename = f'grcnexus_board_report_{today:%Y-%m}.pdf'

        if dry_run:
            self.stdout.write(
                f'Would email {filename} ({len(pdf_bytes)} bytes) to: {", ".join(recipients)}'
            )
            return

        delivered = send_board_report_email(
            recipients,
            pdf_bytes,
            report_data=report_data,
            period_label=period_label,
            filename=filename,
        )
        if delivered:
            org.last_board_report_date = today
            org.last_board_report_sent_at = now
            org.save(update_fields=['last_board_report_date', 'last_board_report_sent_at'])

        self.record_counts(
            sent=delivered,
            recipients=len(recipients),
            pdf_bytes=len(pdf_bytes),
            skipped_disabled=0,
            skipped_window=0,
            skipped_no_recipients=0,
        )
        self.stdout.write(self.style.SUCCESS(
            f'Board report pack complete — delivered={delivered} to {len(recipients)} recipient(s) ({filename}).'
        ))
