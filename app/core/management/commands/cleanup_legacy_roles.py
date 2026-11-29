"""Remove unnecessary legacy Django Group roles and list legacy single-org users."""
from django.contrib.auth.models import Group
from django.core.management.base import BaseCommand
from django.db import transaction

from core.models import User, real_users

LEGACY_GROUP_NAMES = (
    'SuperUser',
    'Department HODs',
    'Department Staff',
    'Auditors',
    'Read-Only',
)


class Command(BaseCommand):
    help = 'Delete unnecessary legacy Django Group roles and report old legacy users.'

    @transaction.atomic
    def handle(self, *args, **options):
        removed = []
        for name in LEGACY_GROUP_NAMES:
            qs = Group.objects.filter(name__iexact=name)
            for grp in qs:
                grp.user_set.clear()
                grp.delete()
                removed.append(name)

        if removed:
            self.stdout.write(self.style.SUCCESS(
                f'Removed {len(removed)} legacy role group(s): {", ".join(removed)}'
            ))
        else:
            self.stdout.write('No legacy role groups remained to remove.')

        legacy_users = (
            real_users()
            .filter(organization_memberships__organization__slug='everest-corp')
            .select_related('department')
            .distinct()
            .order_by('id')
        )
        self.stdout.write(f'\nOld legacy users in Everest Corp ({legacy_users.count()}):')
        for u in legacy_users:
            dept_name = u.department.name if u.department else '—'
            self.stdout.write(
                f'  - #{u.id} {u.username} | dept={dept_name} | legacy_is_hod={u.is_hod} | role={u.role}'
            )
