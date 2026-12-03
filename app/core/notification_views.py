from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST
from django.views import View
from django.views.generic import ListView

from .announcements import AUDIENCE_USERS, send_announcement
from .input_validation import choice
from .mixins import HODOrSuperuserMixin
from .notification_forms import NotificationComposeForm
from .notifications import Notification
from .notification_registry import refresh_notifications_throttled


def _scoped(qs, user, organization=None):
    """Limit notifications to what ``user`` may see within the active tenant."""
    from .tenancy import user_visible_notifications_queryset

    return user_visible_notifications_queryset(user, qs, organization=organization)


class NotificationListView(LoginRequiredMixin, ListView):
    model = Notification
    template_name = 'core/notifications.html'
    context_object_name = 'notifications'
    paginate_by = 50

    def _active_org(self):
        from .tenancy import resolve_user_active_organization

        return resolve_user_active_organization(
            self.request.user, organization=getattr(self.request, 'organization', None)
        )

    def get_queryset(self):
        from .tenancy import get_accessible_organizations

        user = self.request.user
        org = self._active_org()
        if org is not None:
            refresh_notifications_throttled(organization=org)
        elif getattr(user, 'is_auditor', False):
            refresh_notifications_throttled(organizations=list(get_accessible_organizations(user)))
        else:
            refresh_notifications_throttled(
                dept=user.department,
                is_super=bool(user.is_superuser),
            )

        qs = _scoped(Notification.objects.filter(is_cleared=False), user, organization=org)

        # Filter by kind if requested
        kind = choice(
            self.request.GET.get('kind'),
            {value for value, _label in Notification.KIND_CHOICES},
            'kind', allow_blank=True,
        )
        if kind:
            qs = qs.filter(kind=kind)

        # Filter by read state
        state = choice(
            self.request.GET.get('state'), {'unread', 'read'}, 'state',
            allow_blank=True,
        )
        if state == 'unread':
            qs = qs.filter(is_read=False)
        elif state == 'read':
            qs = qs.filter(is_read=True)

        return qs.order_by('-created_at')

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        user = self.request.user
        org = self._active_org()

        base = _scoped(Notification.objects.filter(is_cleared=False), user, organization=org)

        ctx['unread_count'] = base.filter(is_read=False).count()
        ctx['total_count'] = base.count()
        ctx['selected_kind'] = self.request.GET.get('kind', '')
        ctx['selected_state'] = self.request.GET.get('state', '')

        # NOTE: deliberately does NOT auto-mark-as-read on view. Marking is an
        # explicit action (per-item or "mark all read") so unread stays a real
        # work queue.
        return ctx


@require_POST
@login_required
def notification_dismiss(request, pk):
    n = get_object_or_404(Notification, pk=pk)
    org = getattr(request, 'organization', None)
    if not _scoped(Notification.objects.filter(pk=n.pk), request.user, organization=org).exists():
        messages.error(request, 'Not allowed.')
        return redirect('core:notifications')
    n.mark_cleared()
    messages.success(request, 'Notification dismissed.')
    return redirect('core:notifications')


@require_POST
@login_required
def notification_mark_read(request, pk):
    n = get_object_or_404(Notification, pk=pk)
    org = getattr(request, 'organization', None)
    if not _scoped(Notification.objects.filter(pk=n.pk), request.user, organization=org).exists():
        messages.error(request, 'Not allowed.')
        return redirect('core:notifications')
    n.mark_read()
    return redirect(n.action_url or 'core:notifications')


@require_POST
@login_required
def notification_mark_all_read(request):
    user = request.user
    org = getattr(request, 'organization', None)
    qs = _scoped(Notification.objects.filter(is_cleared=False, is_read=False), user, organization=org)
    count = qs.update(is_read=True, read_at=timezone.now())
    messages.success(request, f'{count} notification(s) marked as read.')
    return redirect('core:notifications')


class NotificationComposeView(HODOrSuperuserMixin, View):
    """Send a notification to departments or individual people.

    Superusers and Lead Auditors within an active organization may address any
    department or member in that organization; a department HOD is limited to
    their own department and people inside it.
    """

    template_name = 'core/notification_compose.html'

    def _active_org(self, request):
        from .tenancy import resolve_user_active_organization

        return resolve_user_active_organization(
            request.user, organization=getattr(request, 'organization', None)
        )

    def _render(self, request, form, org=None):
        can_broadcast = bool(
            org is not None
            and (getattr(request.user, 'is_org_admin', False) or getattr(request.user, 'is_lead_auditor', False))
        )
        return render(request, self.template_name, {
            'form': form,
            'is_superuser': can_broadcast,
            'own_department': request.user.department,
            # Keeps the matching picker open when a submission fails, even
            # before the page's script runs.
            'selected_audience': request.POST.get('audience', ''),
        })

    def get(self, request):
        user = request.user
        org = self._active_org(request)
        can_broadcast = bool(
            org is not None
            and (getattr(user, 'is_org_admin', False) or getattr(user, 'is_lead_auditor', False))
        )
        if not can_broadcast and not user.department_id:
            messages.error(
                request,
                'Your account has no department, so there is nobody to notify. '
                'Ask an administrator to assign you to one.',
            )
            return redirect('core:notifications')
        return self._render(request, NotificationComposeForm(user=user, organization=org), org=org)

    def post(self, request):
        user = request.user
        org = self._active_org(request)
        form = NotificationComposeForm(request.POST, user=user, organization=org)
        if not form.is_valid():
            messages.error(request, 'Please fix the errors below.')
            return self._render(request, form, org=org)

        payload = form.targets()
        created = send_announcement(
            user,
            title=form.cleaned_data['title'],
            body=form.cleaned_data.get('body', ''),
            organization=org,
            **payload,
        )

        if not created:
            messages.warning(
                request,
                'Nothing was sent — the chosen audience had no recipients.',
            )
            return redirect('core:notifications')

        noun = 'person' if payload['audience'] == AUDIENCE_USERS else 'department'
        plural = '' if len(created) == 1 else 's'
        message = f'Notification sent to {len(created)} {noun}{plural}.'
        if payload['email']:
            message += ' An email copy will go to everyone who allows email.'
        messages.success(request, message)
        return redirect('core:notifications')
