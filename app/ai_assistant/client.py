"""Server-side HTTP client for the GRC Nexus Hybrid-RAG AI Engine microservice."""
from __future__ import annotations

import logging

import requests
from django.conf import settings

logger = logging.getLogger(__name__)


def _base_url() -> str:
    return getattr(settings, 'AI_SERVICE_URL', 'http://ai:8001').rstrip('/')


def _timeout() -> int:
    return int(getattr(settings, 'AI_SERVICE_TIMEOUT', 60))


def ai_health() -> dict:
    try:
        resp = requests.get(f'{_base_url()}/health', timeout=min(5, _timeout()))
        resp.raise_for_status()
        data = resp.json()
        data['online'] = True
        return data
    except Exception as exc:
        logger.debug('AI engine health check unreachable: %s', exc)
        return {
            'online': False,
            'status': 'offline',
            'kb_ready': False,
            'chunk_count': 0,
            'llm_provider': 'offline',
            'llm_model': '',
            'error': 'AI engine container is starting or offline.',
        }


def ai_policies() -> list[dict]:
    try:
        resp = requests.get(f'{_base_url()}/api/policies', timeout=min(10, _timeout()))
        resp.raise_for_status()
        return resp.json().get('policies', [])
    except Exception as exc:
        logger.debug('AI policies fetch failed: %s', exc)
        return []


def ai_chat(message: str, history: list[dict] | None = None, grc_context: dict | None = None) -> dict:
    try:
        resp = requests.post(
            f'{_base_url()}/api/chat',
            json={
                'message': message,
                'history': history or [],
                'grc_context': grc_context or {},
            },
            timeout=_timeout(),
        )
        resp.raise_for_status()
        return {'ok': True, 'data': resp.json()}
    except requests.RequestException as exc:
        logger.warning('AI chat request failed: %s', exc)
        return {
            'ok': False,
            'error': 'AI Co-Pilot service is unavailable or still initializing. Please try again in a moment.',
        }


def ai_evaluate_risk(
    *,
    confidentiality: int,
    integrity: int,
    availability: int,
    likelihood: int,
    is_internet_facing: bool = True,
    is_customer_data: bool = False,
) -> dict:
    try:
        resp = requests.post(
            f'{_base_url()}/api/risk/evaluate',
            json={
                'confidentiality': confidentiality,
                'integrity': integrity,
                'availability': availability,
                'likelihood': likelihood,
                'is_internet_facing': is_internet_facing,
                'is_customer_data': is_customer_data,
            },
            timeout=min(15, _timeout()),
        )
        resp.raise_for_status()
        return {'ok': True, 'data': resp.json()}
    except requests.RequestException as exc:
        logger.warning('AI risk evaluate failed: %s', exc)
        return {
            'ok': False,
            'error': 'AI Risk Calculator service is temporarily unavailable.',
        }


def ai_reload_kb() -> dict:
    try:
        resp = requests.post(f'{_base_url()}/api/knowledge-base/reload', timeout=max(60, _timeout()))
        resp.raise_for_status()
        return {'ok': True, 'data': resp.json()}
    except requests.RequestException as exc:
        logger.warning('AI KB reload failed: %s', exc)
        return {
            'ok': False,
            'error': f'Could not reload knowledge base: {exc}',
        }
