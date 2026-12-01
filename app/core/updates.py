"""GitHub Releases update checker for GRC Nexus (Superadmin-only)."""
from __future__ import annotations

import json
import logging
import re
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from django.conf import settings
from django.core.cache import cache
from django.utils import timezone

logger = logging.getLogger(__name__)

CACHE_KEY = 'grc:github_latest_release'
_VALID_REPO_RE = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')
_SEMVER_RE = re.compile(r'^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+](.+))?$', re.IGNORECASE)


def normalize_version(raw: str) -> str:
    """Strip whitespace and leading ``v``/``V`` from a release tag."""
    val = (raw or '').strip()
    if val.lower().startswith('v') and len(val) > 1 and val[1].isdigit():
        val = val[1:]
    return val


def parse_semver(raw: str) -> tuple[int, int, int, int, str]:
    """Parse a semantic version into a sortable tuple.

    Stable releases receive ``prerelease_rank = 1`` so ``4.1.0`` sorts higher
    than ``4.1.0-rc1`` (``prerelease_rank = 0``).
    """
    cleaned = normalize_version(raw)
    match = _SEMVER_RE.match(cleaned)
    if not match:
        return (0, 0, 0, 0, cleaned.lower())
    major = int(match.group(1) or 0)
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    suffix = (match.group(4) or '').strip().lower()
    is_stable = 1 if not suffix else 0
    return (major, minor, patch, is_stable, suffix)


def is_newer_version(latest: str, current: str) -> bool:
    """Return True when ``latest`` represents a strictly newer version than ``current``."""
    latest_norm = normalize_version(latest)
    current_norm = normalize_version(current)
    if not latest_norm:
        return False
    return parse_semver(latest_norm) > parse_semver(current_norm)


def _github_get_json(url: str, *, token: str = '', timeout: float = 5.0):
    headers = {
        'Accept': 'application/vnd.github+json',
        'User-Agent': f'GRC-Nexus/{getattr(settings, "APP_VERSION", "4.1.0")}',
        'X-GitHub-Api-Version': '2022-11-28',
    }
    if token:
        headers['Authorization'] = f'Bearer {token}'
    req = Request(url, headers=headers, method='GET')
    with urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode('utf-8'))


def fetch_github_latest_release(
    repo: str | None = None,
    *,
    token: str | None = None,
    timeout: float = 5.0,
) -> dict:
    """Query GitHub Releases (with /tags fallback) and compare against ``APP_VERSION``."""
    repo_slug = (repo if repo is not None else getattr(settings, 'GITHUB_REPO', '')).strip()
    current_version = normalize_version(getattr(settings, 'APP_VERSION', '4.1.0'))
    repo_url = f'https://github.com/{repo_slug}' if _VALID_REPO_RE.match(repo_slug) else ''
    checked_at = timezone.now().isoformat()

    base_result = {
        'status': 'error',
        'current_version': current_version,
        'latest_version': '',
        'release_tag': '',
        'release_name': '',
        'release_notes': '',
        'release_url': repo_url,
        'repo_url': repo_url,
        'published_at': '',
        'checked_at': checked_at,
        'update_available': False,
        'error': '',
    }

    if not _VALID_REPO_RE.match(repo_slug):
        base_result['error'] = 'Invalid GITHUB_REPO configuration.'
        return base_result

    api_token = (token if token is not None else getattr(settings, 'GITHUB_TOKEN', '')).strip()
    release_api = f'https://api.github.com/repos/{repo_slug}/releases/latest'

    try:
        data = _github_get_json(release_api, token=api_token, timeout=timeout)
        tag = (data.get('tag_name') or data.get('name') or '').strip()
        if not tag:
            base_result['status'] = 'no_releases'
            return base_result
        latest = normalize_version(tag)
        newer = is_newer_version(latest, current_version)
        return {
            **base_result,
            'status': 'update_available' if newer else 'up_to_date',
            'latest_version': latest,
            'release_tag': tag,
            'release_name': (data.get('name') or tag).strip(),
            'release_notes': (data.get('body') or '').strip()[:4000],
            'release_url': (data.get('html_url') or f'{repo_url}/releases/tag/{tag}').strip(),
            'published_at': (data.get('published_at') or '').strip(),
            'update_available': newer,
        }
    except HTTPError as exc:
        if exc.code == 404:
            # No formal GitHub Release yet — inspect tags as a lightweight fallback.
            try:
                tags = _github_get_json(
                    f'https://api.github.com/repos/{repo_slug}/tags?per_page=1',
                    token=api_token,
                    timeout=timeout,
                )
                if isinstance(tags, list) and tags:
                    tag = (tags[0].get('name') or '').strip()
                    latest = normalize_version(tag)
                    newer = is_newer_version(latest, current_version)
                    return {
                        **base_result,
                        'status': 'update_available' if newer else 'up_to_date',
                        'latest_version': latest,
                        'release_tag': tag,
                        'release_name': tag,
                        'release_notes': 'Latest Git tag detected on GitHub.',
                        'release_url': f'{repo_url}/releases/tag/{tag}',
                        'update_available': newer,
                    }
                return {**base_result, 'status': 'no_releases'}
            except (HTTPError, URLError, TimeoutError, ValueError, OSError) as tag_exc:
                logger.warning('GitHub tag fallback check failed for %s: %s', repo_slug, tag_exc)
                return {**base_result, 'status': 'no_releases'}
        logger.warning('GitHub release check HTTP %s for %s', exc.code, repo_slug)
        base_result['error'] = f'GitHub API returned HTTP {exc.code}.'
        return base_result
    except (URLError, TimeoutError, ValueError, OSError) as exc:
        logger.warning('GitHub release check failed for %s: %s', repo_slug, exc)
        base_result['error'] = f'Unable to reach GitHub: {exc}'
        return base_result


def check_github_release(*, force: bool = False, timeout: float = 5.0) -> dict:
    """Return cached release check status, querying GitHub when needed or forced."""
    if not force:
        cached = cache.get(CACHE_KEY)
        if isinstance(cached, dict):
            return cached

    result = fetch_github_latest_release(timeout=timeout)
    ttl = int(getattr(settings, 'UPDATE_CHECK_CACHE_TTL', 6 * 3600))
    if result.get('status') == 'error':
        ttl = min(ttl, 600)
    cache.set(CACHE_KEY, result, timeout=ttl)
    return result


def get_cached_release_status(*, auto_fetch: bool = False) -> dict | None:
    """Return cached release status; optionally trigger a short-timeout refresh."""
    cached = cache.get(CACHE_KEY)
    if isinstance(cached, dict):
        return cached
    if auto_fetch and getattr(settings, 'UPDATE_CHECK_ENABLED', True):
        return check_github_release(force=False, timeout=3.0)
    return None
