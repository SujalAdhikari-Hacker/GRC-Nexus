"""
Context processor for the incidents app.

Injects open-incident counters into every template so the sidebar shows a
badge on *Incidents* the same way tickets do.
"""


def incident_counters(request):
    """Add open-incident counts to the template context for authenticated users."""
    user = getattr(request, 'user', None)
    if user is None or not user.is_authenticated:
        return {}

    from core.mixins import scope_queryset
    from .models import Incident

    base = scope_queryset(
        Incident.objects.all(),
        user,
        organization=getattr(request, 'organization', None),
    )

    open_count = base.exclude(status='closed').count()
    critical_open = base.exclude(status='closed').filter(
        severity='critical'
    ).exists()

    return {
        'open_incidents_count': open_count,
        'open_incidents_critical': critical_open,
    }
