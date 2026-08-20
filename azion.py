#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
azion.py — cliente da API da Azion (v3), com retry, backoff e paginação.

TODO todo o HTTP da aplicação passa por aqui. A v3 está deprecada; migrar para a v4
significa reescrever só este arquivo, sem tocar em engine.py nem server.py.

Sem dependências externas — apenas a stdlib.
"""

from __future__ import annotations

import json
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_BASE_URL = "https://api.azionapi.net"
ACCEPT_HEADER = "application/json; version=3"

# Status que valem uma nova tentativa: rate limit e indisponibilidade momentânea.
RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class ApiError(Exception):
    def __init__(self, status: int, message: str, payload: Any = None):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.payload = payload


class AzionClient:
    def __init__(
        self,
        token: str,
        base_url: str = DEFAULT_BASE_URL,
        timeout: int = 30,
        max_retries: int = 5,
        verbose: bool = False,
    ):
        self.token = token
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_retries = max_retries
        self.verbose = verbose

    # -- baixo nível --------------------------------------------------------------------

    def request(
        self,
        method: str,
        path: str,
        body: Optional[dict] = None,
        params: Optional[dict] = None,
    ) -> Tuple[int, Any]:
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)

        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Accept": ACCEPT_HEADER,
            "Authorization": f"Token {self.token}",
            "User-Agent": "azion-rule-builder/1.0",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"

        attempt = 0
        while True:
            attempt += 1
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                # nunca logamos headers — o token está neles
                if self.verbose:
                    sys.stderr.write(f"[http] {method} {url}\n")
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                    return resp.status, (json.loads(raw) if raw else None)
            except urllib.error.HTTPError as exc:
                raw = exc.read()
                try:
                    parsed = json.loads(raw) if raw else None
                except json.JSONDecodeError:
                    parsed = raw.decode("utf-8", "replace")
                if exc.code in RETRYABLE_STATUS and attempt <= self.max_retries:
                    self._backoff(attempt, exc.headers.get("Retry-After"))
                    continue
                raise ApiError(exc.code, str(parsed)[:800], parsed) from None
            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt <= self.max_retries:
                    self._backoff(attempt, None)
                    continue
                raise ApiError(0, f"erro de rede: {exc}") from None

    def _backoff(self, attempt: int, retry_after: Optional[str]) -> None:
        if retry_after:
            try:
                delay = float(retry_after)
            except ValueError:
                delay = 2.0 ** attempt
        else:
            delay = 2.0 ** attempt
        # jitter evita que várias threads voltem juntas e estourem o rate limit de novo
        delay = min(delay, 60.0) + random.uniform(0, 0.75)
        if self.verbose:
            sys.stderr.write(f"[retry] tentativa {attempt}, aguardando {delay:.1f}s\n")
        time.sleep(delay)

    def paginate(self, path: str, page_size: int = 100) -> List[dict]:
        out: List[dict] = []
        page = 1
        while True:
            _, data = self.request("GET", path, params={"page": page, "page_size": page_size})
            if not data:
                break
            results = data.get("results") if isinstance(data, dict) else data
            if not results:
                break
            out.extend(results)
            if isinstance(data, dict):
                total = data.get("total_pages") or data.get("count")
                if data.get("total_pages") and page >= data["total_pages"]:
                    break
                if total is not None and not data.get("total_pages") and len(out) >= total:
                    break
            if len(results) < page_size:
                break
            page += 1
        return out

    # -- recursos -----------------------------------------------------------------------

    def list_firewalls(self) -> List[dict]:
        return self.paginate("/edge_firewall")

    def list_rules(self, firewall_id: Any) -> List[dict]:
        return self.paginate(f"/edge_firewall/{firewall_id}/rules_engine")

    def create_rule(self, firewall_id: Any, body: dict) -> dict:
        _, data = self.request("POST", f"/edge_firewall/{firewall_id}/rules_engine", body=body)
        return (data or {}).get("results", data)

    def update_rule(self, firewall_id: Any, rule_id: Any, body: dict) -> dict:
        _, data = self.request(
            "PATCH", f"/edge_firewall/{firewall_id}/rules_engine/{rule_id}", body=body
        )
        return (data or {}).get("results", data)

    def delete_rule(self, firewall_id: Any, rule_id: Any) -> None:
        self.request("DELETE", f"/edge_firewall/{firewall_id}/rules_engine/{rule_id}")
