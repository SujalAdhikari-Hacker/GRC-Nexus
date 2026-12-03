from django.contrib.auth import views as auth_views
from django.urls import include, path
from django.views.generic import RedirectView

from core.admin import platform_admin_site
from core.auth_views import SecurePasswordChangeView
from core.login_view import ThrottledLoginView
from core.tenant_admin import tenant_admin_site


class PostOnlyLogoutView(auth_views.LogoutView):
    """Sign-out must be a POST (CSRF-protected), never a GET.

    Django 4.2 still answers GET /logout/, which lets a third-party page log
    the user out with a bare <img>/link. Restrict it to POST.
    """

    http_method_names = ['post', 'options']


urlpatterns = [
    path('admin/', platform_admin_site.urls),
    path('org-admin/db/', tenant_admin_site.urls),

    # Auth
    path('', include('core.urls')),
    path('assets/', include('assets.urls')),
    path('risks/', include('risks.urls')),
    path('controls/', include('controls.urls')),
    path('policies/', include('policies.urls')),
    path('vendors/', include('vendors.urls')),
    path('frameworks/', include('frameworks.urls')),
    path('vulnerabilities/', include('vulnerabilities.urls')),
    path('kris/', include('kris.urls')),
    path('audits/', include('audits.urls')),
    path('threat-intel/', include('threatintel.urls')),
    path('tickets/', include('tickets.urls')),
    path('incidents/', include('incidents.urls')),
    path('ai/', include('ai_assistant.urls')),

    path('favicon.ico', RedirectView.as_view(url='/static/img/favicon.svg', permanent=True)),
]

# Auth URLs live here rather than in core.urls so the login/logout names stay
# the Django defaults used by LOGIN_URL / LOGOUT_REDIRECT_URL.
urlpatterns += [
    path('login/', ThrottledLoginView.as_view(
        template_name='registration/login.html'), name='login'),
    path('logout/', PostOnlyLogoutView.as_view(), name='logout'),
    path('password-change/', SecurePasswordChangeView.as_view(
        template_name='registration/password_change_form.html',
    ), name='password_change'),
]

# WhiteNoise serves STATIC_ROOT in production. Uploaded media is served only
# through core.media.download_media, which enforces login + department scoping;
# the raw /media/ mount is intentionally removed so it cannot be bypassed.


# ---------------------------------------------------------------------------
# Custom error handlers
#
# With DEBUG=False Django already renders 404.html / 403.html / 500.html
# automatically. These handlers add the attempted path (and any permission
# message) to the context so the pages can explain *why* access was denied —
# most denials in GRC Nexus are cross-department access attempts.
# ---------------------------------------------------------------------------

import logging

logger = logging.getLogger(__name__)


def handler400(request, exception=None):
    from django.shortcuts import render
    logger.warning(
        'Bad request request_id=%s path=%s',
        getattr(request, 'request_id', '-'), request.path,
    )
    return render(
        request, '400.html', {'request_path': request.path}, status=400
    )


def handler403(request, exception=None):
    from django.shortcuts import render
    logger.warning(
        'Permission denied request_id=%s path=%s user=%s',
        getattr(request, 'request_id', '-'),
        request.path,
        getattr(getattr(request, 'user', None), 'pk', 'anonymous'),
    )
    return render(
        request, '403.html', {'request_path': request.path}, status=403
    )


def handler404(request, exception=None):
    from django.shortcuts import render
    return render(
        request, '404.html', {'request_path': request.path}, status=404
    )


def handler500(request):
    from django.shortcuts import render
    logger.error(
        'Rendering 500 request_id=%s path=%s',
        getattr(request, 'request_id', '-'), request.path,
    )
    # Pass the request so context processors (including the CSP nonce) run.
    return render(
        request, '500.html', {'request_path': request.path}, status=500
    )

