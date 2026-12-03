from django.apps import AppConfig
from django.db import connection
from django.db.models.signals import post_migrate
from django.dispatch import receiver


class CoreConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'core'

    def ready(self):
        from django.contrib import admin

        admin.site.has_permission = lambda request: bool(
            request.user.is_active and request.user.is_superuser
        )
        import core.settings_model  # noqa
        import core.notification_signals  # noqa
        import core.audit_signals  # noqa

        from django.apps import apps
        from django.contrib.admin.sites import NotRegistered
        from django.contrib.auth import get_user_model
        from core.models import Organization, OrganizationMember

        # Global /admin/ (Django Base for Superadmin) exposes ONLY Organization,
        # OrganizationMember, and User (Org Admin provisioning). All tenant GRC
        # operational tables live exclusively in each tenant's /org-admin/db/.
        admin.autodiscover()
        allowed_models = {get_user_model(), Organization, OrganizationMember}
        for model in list(admin.site._registry.keys()):
            if model not in allowed_models:
                try:
                    admin.site.unregister(model)
                except NotRegistered:
                    pass
        # Also catch any app imported lazily
        for model in apps.get_models():
            if model not in allowed_models and admin.site.is_registered(model):
                try:
                    admin.site.unregister(model)
                except NotRegistered:
                    pass


@receiver(post_migrate)
def install_row_level_security(sender, **kwargs):
    """Re-apply RLS after every migration run.

    The dedicated ``core.0011`` migration handles the existing database, but
    a fresh database may create business tables after that migration. Running
    the idempotent installer once all apps have migrated guarantees every
    scoped table gets a policy.
    """
    if getattr(sender, 'label', None) != 'core':
        return
    if connection.vendor != 'postgresql':
        return

    # Do not swallow failures: a deployment that cannot install its RLS
    # backstop should fail the migration instead of starting unprotected.
    from core.rls import apply_rls

    apply_rls(connection=connection)
