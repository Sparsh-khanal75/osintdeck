"""Shared HTTP client factory and helpers."""

from __future__ import annotations

from typing import Any

import httpx

from osintdeck.config import Settings


def build_client(settings: Settings) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=httpx.Timeout(settings.http_timeout),
        headers={"User-Agent": settings.user_agent, "Accept": "application/json, */*"},
        follow_redirects=False,
        limits=httpx.Limits(max_connections=50, max_keepalive_connections=10),
    )


async def get_json(
    client: httpx.AsyncClient, url: str, *, allow_404: bool = False, **kwargs: Any
) -> Any:
    """GET ``url`` and decode JSON. Returns ``None`` on 404 when ``allow_404`` is set."""
    response = await client.get(url, **kwargs)
    if allow_404 and response.status_code == 404:
        return None
    response.raise_for_status()
    return response.json()
