"""Compose-and-send notifications from the app.

A HOD or a superuser writes a message and picks an audience:

* **every department** (superusers only) — one row per department;
* **my department** — one row for the sender's own department;
* **specific departments** (superusers only) — one row per chosen department;
* **specific people** — one row per person, addressed to them alone.

Delivery reuses :class:`core.notifications.Notification`, so announcements show
up in the bell, on the notifications page and in the unread badge exactly like
every other alert, and are scoped by the same rules. Nothing new needs to be
added to the notification list.

Authorization is enforced twice: the form only offers departments and people the
sender may reach, and :func:`resolve_targets` re-checks the audience before any
row is written.
"""
from django.db import transaction

from .models import Department, User
from .notifications import Notification

ANNOUNCEMENT_KIND = 'announcement'

AUDIENCE_ALL = 'all'
AUDIENCE_MY_DEPARTMENT = 'my_department'
AUDIENCE_DEPARTMENTS = 'departments'
AUDIENCE_USERS = 'users'


def _can_address_org(user, organization=None):
    """Return True if ``user`` can broadcast across departments in ``organization``."""
    if getattr(user, 'is_superadmin', False):
        return False
    if organization is not None and (
        getattr(user, 'is_org_admin', False) or getattr(user, 'is_lead_auditor', False)
    ):
        from .tenancy import user_can_access_organization
        return user_can_access_organization(user, organization)
    return False


def allowed_audiences(user, organization=None):
    """Audience keys this user may pick, in display order."""
    from .tenancy import resolve_user_active_organization

    if getattr(user, 'is_superadmin', False):
        return []
    org = resolve_user_active_organization(user, organization=organization)
    if _can_address_org(user, org):
        choices = [AUDIENCE_ALL]
        if user.department_id and (org is None or getattr(user.department, 'organization_id', None) == org.pk):
            choices.append(AUDIENCE_MY_DEPARTMENT)
        choices.extend([AUDIENCE_DEPARTMENTS, AUDIENCE_USERS])
        return choices
    return [AUDIENCE_MY_DEPARTMENT, AUDIENCE_USERS]


def audience_label(user, key):
    """Short label for an audience key."""
    if key == AUDIENCE_ALL:
        return 'Every department'
    if key == AUDIENCE_MY_DEPARTMENT:
        return 'My department'
    if key == AUDIENCE_DEPARTMENTS:
        return 'Specific departments'
    return 'Specific people'


def audience_description(user, key):
    """One line explaining who an audience reaches."""
    if key == AUDIENCE_ALL:
        return 'Everyone in every department.'
    if key == AUDIENCE_MY_DEPARTMENT:
        if user.department_id:
            return f'Everyone in {user.department}.'
        return 'Everyone in your department.'
    if key == AUDIENCE_DEPARTMENTS:
        return 'Tick the departments that should receive it.'
    return 'Tick the people who should receive it.'


def audience_options(user, organization=None):
    """Radio options for the composer: key, label and explanation."""
    return [
        {
            'key': key,
            'label': audience_label(user, key),
            'description': audience_description(user, key),
        }
        for key in allowed_audiences(user, organization=organization)
    ]


def visible_departments(user, organization=None):
    """Departments this user may address."""
    from .tenancy import organization_departments_queryset, resolve_user_active_organization

    org = resolve_user_active_organization(user, organization=organization)
    if org is not None:
        qs = organization_departments_queryset(org)
        if _can_address_org(user, org):
            return qs
        if user.department_id and getattr(user.department, 'organization_id', None) == org.pk:
            return qs.filter(pk=user.department_id)
        return qs.none()

    qs = Department.objects.order_by('name')
    if getattr(user, 'is_superadmin', False) or getattr(user, 'is_auditor', False):
        return qs.none()
    if getattr(user, 'is_org_admin', False):
        return qs.none()
    if user.department_id:
        return qs.filter(pk=user.department_id)
    return qs.none()


def selectable_users(user, organization=None):
    """People this user may message directly."""
    from .tenancy import organization_users_queryset, resolve_user_active_organization

    if getattr(user, 'is_superadmin', False):
        return User.objects.none()

    org = resolve_user_active_organization(user, organization=organization)
    if org is not None:
        qs = organization_users_queryset(org, User.objects.filter(is_active=True)).select_related('department')
        if _can_address_org(user, org):
            return qs.order_by('username')
        if user.department_id:
            return qs.filter(department_id=user.department_id).order_by('username')
        return qs.none()

    qs = User.objects.filter(is_active=True).select_related('department')
    if getattr(user, 'is_auditor', False) or getattr(user, 'is_org_admin', False):
        return qs.none()
    if user.department_id:
        return qs.filter(department_id=user.department_id).order_by('username')
    return qs.none()


def resolve_targets(user, audience, departments=(), users=(), organization=None):
    """Return ``[(owner_dept, recipient), ...]`` for one announcement.

    ``owner_dept`` is ``None`` for a direct message so that only the named
    person sees it — a department must never be implied by the recipient.
    """
    from .tenancy import resolve_user_active_organization

    org = resolve_user_active_organization(user, organization=organization)
    can_broadcast = _can_address_org(user, org)

    if audience == AUDIENCE_ALL:
        if not can_broadcast:
            raise PermissionError('Only a superuser or Lead Auditor in an active organization may notify every department.')
        depts = visible_departments(user, organization=org)
        return [(dept, None) for dept in depts]

    if audience == AUDIENCE_MY_DEPARTMENT:
        if not user.department_id:
            raise ValueError('Your account has no department to notify.')
        if org is not None and getattr(user.department, 'organization_id', None) != org.pk:
            raise PermissionError('Your department does not belong to this organization.')
        return [(user.department, None)]

    if audience == AUDIENCE_DEPARTMENTS:
        if not can_broadcast:
            raise PermissionError('Only a superuser or Lead Auditor in an active organization may notify other departments.')
        allowed = set(
            visible_departments(user, organization=org).values_list('pk', flat=True)
        )
        chosen = [d for d in departments if d.pk in allowed]
        return [(dept, None) for dept in chosen]

    if audience == AUDIENCE_USERS:
        reachable = set(selectable_users(user, organization=org).values_list('pk', flat=True))
        return [
            (None, person)
            for person in users
            if person.pk in reachable
        ]

    raise ValueError(f'Unknown audience {audience!r}')


def send_announcement(user, title, body='', audience=AUDIENCE_MY_DEPARTMENT,
                      departments=(), users=(), email=False, organization=None):
    """Create the notification rows for one announcement.

    Returns the list of created notifications. When ``email`` is true each row
    is also mailed to the people who can see it, after the transaction commits.
    """
    from .tenancy import resolve_user_active_organization

    title = (title or '').strip()
    if not title:
        raise ValueError('An announcement needs a title.')

    org = resolve_user_active_organization(user, organization=organization)
    pairs = resolve_targets(user, audience, departments, users, organization=org)
    if not pairs:
        return []

    created = []
    with transaction.atomic():
        for owner_dept, recipient in pairs:
            row_org = org or getattr(owner_dept, 'organization', None)
            if row_org is None and recipient is not None:
                row_org = getattr(getattr(recipient, 'department', None), 'organization', None)
            created.append(Notification.objects.create(
                kind=ANNOUNCEMENT_KIND,
                owner_dept=owner_dept,
                organization=row_org,
                recipient=recipient,
                title=title,
                body=(body or '').strip(),
                sent_by=user,
            ))

        if email:
            from .email_config import schedule_announcement_email
            for notification in created:
                schedule_announcement_email(notification)

    return created


def recipients_for(notification):
    """Every active user who can see ``notification``."""
    if notification.recipient_id:
        return [notification.recipient]
    if notification.owner_dept_id:
        return list(User.objects.filter(
            department_id=notification.owner_dept_id, is_active=True,
        ))
    return []
