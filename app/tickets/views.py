from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse_lazy
from django.views.decorators.http import require_POST
from django.views.generic import (
    CreateView,
    DetailView,
    ListView,
    UpdateView,
)

from core.emails import email_pref_allows, send_email, site_url
from core.input_validation import choice, integer, positive_int, search_query, text
from core.mixins import (
    ChangeScopedMixin,
    DepartmentCreateMixin,
    DepartmentPinnedMixin,
    DepartmentScopedMixin,
    HODOrSuperuserMixin,
    scope_queryset,
    user_can_change,
)
from core.models import User

from .forms import TicketCommentForm, TicketForm
from .models import Ticket


def _get_ticket_for_change_or_403(request, pk):
    """Resolve a ticket for a *write* endpoint, enforcing write access.

    Commenting, assigning and status changes all go through here, so a
    read-only share must not be enough.
    """
    ticket = get_object_or_404(Ticket, pk=pk)
    if not user_can_change(request.user, ticket):
        raise PermissionDenied
    return ticket


# ==================================================================
# TICKET LIST — department-scoped, filterable
# ==================================================================

class TicketListView(DepartmentScopedMixin, ListView):
    model = Ticket
    template_name = 'tickets/ticket_list.html'
    context_object_name = 'tickets'
    paginate_by = 25
    department_field = 'owner_dept'

    def get_queryset(self):
        qs = super().get_queryset().select_related(
            'owner_dept', 'assigned_to', 'assigned_by'
        )
        q = search_query(self.request.GET.get('q', ''))
        if q:
            qs = qs.filter(
                Q(ticket_id__icontains=q) |
                Q(title__icontains=q) |
                Q(description__icontains=q)
            )
        status = choice(
            self.request.GET.get('status'),
            {value for value, _label in Ticket.STATUS_CHOICES},
            'status', allow_blank=True,
        )
        if status:
            qs = qs.filter(status=status)
        priority = integer(
            self.request.GET.get('priority'), 'priority',
            minimum=1, maximum=4, default=0,
        )
        if priority:
            qs = qs.filter(priority=priority)
        source = choice(
            self.request.GET.get('source'),
            {value for value, _label in Ticket.SOURCE_CHOICES},
            'source', allow_blank=True,
        )
        if source:
            qs = qs.filter(source=source)
        assigned = choice(
            self.request.GET.get('assigned'), {'me', 'unassigned'},
            'assigned', allow_blank=True,
        )
        if assigned == 'me':
            qs = qs.filter(assigned_to=self.request.user)
        elif assigned == 'unassigned':
            qs = qs.filter(assigned_to__isnull=True)
        return qs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        all_tickets = list(self.get_queryset())
        user = self.request.user
        ctx['statuses'] = Ticket.STATUS_CHOICES
        ctx['priorities'] = Ticket.PRIORITY_CHOICES
        ctx['sources'] = Ticket.SOURCE_CHOICES
        ctx['search_query'] = self.request.GET.get('q', '')
        ctx['selected_status'] = self.request.GET.get('status', '')
        ctx['selected_priority'] = self.request.GET.get('priority', '')
        ctx['selected_source'] = self.request.GET.get('source', '')
        ctx['selected_assigned'] = self.request.GET.get('assigned', '')
        ctx['total_count'] = len(all_tickets)
        ctx['open_count'] = sum(1 for t in all_tickets if t.is_open)
        ctx['unassigned_count'] = sum(1 for t in all_tickets if t.is_open and not t.assigned_to_id)
        ctx['overdue_count'] = sum(1 for t in all_tickets if t.is_overdue)
        ctx['my_count'] = sum(1 for t in all_tickets if t.assigned_to_id == user.pk and t.is_open)
        return ctx


# ==================================================================
# MY TICKETS
# ==================================================================

class MyTicketsView(LoginRequiredMixin, ListView):
    model = Ticket
    template_name = 'tickets/my_tickets.html'
    context_object_name = 'tickets'
    paginate_by = 25

    def get_queryset(self):
        return scope_queryset(
            Ticket.objects.filter(assigned_to=self.request.user),
            self.request.user,
            organization=getattr(self.request, 'organization', None),
        ).select_related('owner_dept', 'assigned_by')

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        all_mine = list(self.get_queryset())
        ctx['total_count'] = len(all_mine)
        ctx['open_count'] = sum(1 for t in all_mine if t.is_open)
        ctx['overdue_count'] = sum(1 for t in all_mine if t.is_overdue)
        ctx['resolved_count'] = sum(1 for t in all_mine if t.status in ('resolved', 'closed'))
        return ctx


# ==================================================================
# AVAILABLE QUEUE — unassigned tickets I can work on
# ==================================================================

class AvailableTicketsView(LoginRequiredMixin, ListView):
    model = Ticket
    template_name = 'tickets/available_tickets.html'
    context_object_name = 'tickets'
    paginate_by = 25

    def get_queryset(self):
        qs = scope_queryset(
            Ticket.objects.filter(assigned_to__isnull=True, status='open'),
            self.request.user,
        ).select_related('owner_dept')
        return qs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['total_count'] = self.get_queryset().count()
        return ctx


# ==================================================================
# TICKET DETAIL
# ==================================================================

class TicketDetailView(DepartmentScopedMixin, DetailView):
    model = Ticket
    template_name = 'tickets/ticket_detail.html'
    context_object_name = 'ticket'
    department_field = 'owner_dept'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        from core.models import real_users
        from core.tenancy import organization_users_queryset

        ticket_org = (
            getattr(self.object, 'organization', None)
            or getattr(getattr(self.object, 'owner_dept', None), 'organization', None)
            or getattr(self.request, 'organization', None)
        )
        if ticket_org is not None:
            assignable = organization_users_queryset(ticket_org).filter(is_active=True)
        elif self.object.owner_dept_id:
            assignable = real_users(self.object.owner_dept.users).filter(is_active=True)
        else:
            assignable = real_users().filter(is_active=False)
        ctx['assignable_users'] = assignable.order_by('username')
        ctx['comments'] = self.object.comments.select_related('author').order_by('created_at')
        ctx['comment_form'] = TicketCommentForm()
        return ctx


# ==================================================================
# CREATE / EDIT
# ==================================================================

class TicketCreateView(DepartmentCreateMixin, HODOrSuperuserMixin, CreateView):
    model = Ticket
    form_class = TicketForm
    template_name = 'tickets/ticket_form.html'

    def get_initial(self):
        initial = super().get_initial()
        active_org = getattr(self.request, 'organization', None)
        if active_org is not None:
            initial['owner_dept'] = active_org.get_default_department()
        elif self.request.user.department_id:
            initial['owner_dept'] = self.request.user.department
        return initial

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs['user'] = self.request.user
        kwargs['organization'] = getattr(self.request, 'organization', None)
        return kwargs

    def form_valid(self, form):
        active_org = getattr(self.request, 'organization', None)
        if active_org is not None:
            form.instance.organization = active_org
        form.instance.created_by = self.request.user
        form.instance.updated_by = self.request.user
        form.apply_link(form.instance)
        response = super().form_valid(form)
        messages.success(self.request, f'Ticket {self.object.ticket_id} created.')
        return response

    def get_success_url(self):
        return reverse_lazy('tickets:detail', kwargs={'pk': self.object.pk})


class TicketUpdateView(DepartmentPinnedMixin, ChangeScopedMixin, UpdateView):
    model = Ticket
    form_class = TicketForm
    template_name = 'tickets/ticket_form.html'
    department_field = 'owner_dept'

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs['user'] = self.request.user
        kwargs['organization'] = getattr(self.request, 'organization', None)
        return kwargs

    def form_valid(self, form):
        form.instance.updated_by = self.request.user
        form.apply_link(form.instance)
        response = super().form_valid(form)
        messages.success(self.request, f'Ticket {self.object.ticket_id} updated.')
        return response

    def get_success_url(self):
        return reverse_lazy('tickets:detail', kwargs={'pk': self.object.pk})


# ==================================================================
# ACTIONS — claim, assign, status, comment
# ==================================================================

@login_required
@require_POST
def ticket_claim(request, pk):
    """User claims an unassigned ticket for themselves."""
    ticket = _get_ticket_for_change_or_403(request, pk)

    if ticket.assigned_to_id:
        messages.warning(request, f'{ticket.ticket_id} is already assigned to {ticket.assigned_to}.')
        return redirect('tickets:detail', pk=pk)

    ticket.assigned_to = request.user
    ticket.assigned_by = request.user
    ticket.status = 'assigned'
    ticket.updated_by = request.user
    ticket.save()

    messages.success(request, f'{ticket.ticket_id} claimed by you.')
    return redirect('tickets:detail', pk=pk)


@login_required
@require_POST
def ticket_assign(request, pk):
    """HOD/Lead Auditor/admin assigns a ticket to a user within the same org/dept."""
    if not (
        getattr(request.user, 'is_superadmin', False)
        or getattr(request.user, 'is_lead_auditor', False)
        or request.user.is_hod
    ):
        raise PermissionDenied
    ticket = _get_ticket_for_change_or_403(request, pk)

    user_id = positive_int(
        request.POST.get('assigned_to'), 'assigned_to'
    )
    try:
        assignee = User.objects.get(pk=user_id, is_active=True)
    except User.DoesNotExist:
        messages.error(request, 'User not found.')
        return redirect('tickets:detail', pk=pk)

    target_org = (
        getattr(ticket, 'organization', None)
        or getattr(getattr(ticket, 'owner_dept', None), 'organization', None)
        or getattr(request, 'organization', None)
    )
    if target_org is not None:
        from core.tenancy import organization_user_ids

        if assignee.pk not in organization_user_ids(target_org) and not getattr(assignee, 'is_superadmin', False):
            messages.error(request, 'You can only assign tickets within this client organization.')
            return redirect('tickets:detail', pk=pk)
    elif not getattr(request.user, 'is_superadmin', False):
        dept_id = request.user.department_id
        if assignee.department_id != dept_id:
            messages.error(request, 'You can only assign tickets within your department.')
            return redirect('tickets:detail', pk=pk)

    ticket.assigned_to = assignee
    ticket.assigned_by = request.user
    if ticket.status == 'open':
        ticket.status = 'assigned'
    ticket.updated_by = request.user
    ticket.save()

    # Immediate "you've been assigned" email, if the assignee wants it. This is
    # a best-effort side effect — send_email() never raises.
    if assignee != request.user and email_pref_allows(assignee, 'email_on_ticket_assigned'):
        send_email(
            subject=(
                f'[GRC Nexus] {ticket.ticket_id} assigned to you — '
                f'{ticket.title[:80]}'
            ),
            text_body=(
                f'{request.user.get_full_name() or request.user.username} '
                f'assigned {ticket.ticket_id} to you.\n\n'
                f'Title:    {ticket.title}\n'
                f'Priority: {ticket.get_priority_display()}\n'
                f'Due:      {ticket.due_date or "no due date"}\n\n'
                f'Open it in GRC Nexus: '
                f'{site_url(reverse_lazy("tickets:detail", kwargs={"pk": ticket.pk}))}\n'
            ),
            recipients=[assignee.email],
        )

    messages.success(request, f'{ticket.ticket_id} assigned to {assignee.username}.')
    return redirect('tickets:detail', pk=pk)


@login_required
@require_POST
def ticket_update_status(request, pk):
    """Quick inline status update."""
    ticket = _get_ticket_for_change_or_403(request, pk)
    new_status = choice(
        request.POST.get('status'),
        {value for value, _label in Ticket.STATUS_CHOICES},
        'status',
    )

    valid = [s[0] for s in Ticket.STATUS_CHOICES]
    if new_status in valid:
        ticket.status = new_status
        ticket.updated_by = request.user

        resolution = text(
            request.POST.get('resolution_notes', ''), 'resolution_notes',
            5000, allow_blank=True, strip=True,
        )
        if resolution:
            ticket.resolution_notes = resolution

        ticket.save()
        messages.success(request, f'{ticket.ticket_id} status → {ticket.get_status_display()}.')
    else:
        messages.error(request, 'Invalid status.')

    return redirect('tickets:detail', pk=pk)


@login_required
@require_POST
def ticket_add_comment(request, pk):
    ticket = _get_ticket_for_change_or_403(request, pk)
    form = TicketCommentForm(request.POST)

    if form.is_valid():
        comment = form.save(commit=False)
        comment.ticket = ticket
        comment.author = request.user
        comment.save()
        messages.success(request, 'Comment added.')
    else:
        messages.error(request, 'Comment cannot be empty.')

    return redirect('tickets:detail', pk=pk)
