#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
azion.py — cliente da API da Azion, em duas versões: v4 (padrão) e v3 (deprecada).

Todo o HTTP da aplicação passa por aqui, e toda a diferença entre as duas versões da API
também. O resto do programa (engine.py, catalog.py, a interface) trabalha sempre com um
formato NEUTRO, que por acaso é o formato da v3 — porque foi o primeiro a existir.

    regra neutra (o que engine.py monta e compara)
        {"name", "description", "is_active",
         "criteria": [[{"conditional", "variable", "operator", "argument"}]],
         "behaviors": [{"name": "deny"}]}

    firewall neutro (o que a interface exibe)
        {"id", "name", "is_active",
         "waf_enabled", "edge_functions_enabled", "network_protection_enabled"}

Cada cliente traduz esse formato neutro para o da sua versão na escrita, e de volta na
leitura. Por isso `engine.plan_for_firewall` e `engine.verify_applied` funcionam iguais
nas duas versões: eles nunca veem o formato de fio.

O que muda da v3 para a v4 (conferido contra o OpenAPI oficial da Azion, openapi 4.0.0,
aziontech/azionapi-openapi):

    | | v3 | v4 |
    |---|---|---|
    | base URL      | api.azionapi.net              | api.azion.com/v4                     |
    | Accept        | application/json; version=3   | application/json                     |
    | firewalls     | /edge_firewall                | /workspace/firewalls                 |
    | regras        | .../{id}/rules_engine         | /workspace/firewalls/{id}/request_rules |
    | network lists | /network_lists                | /workspace/network_lists             |
    | ativo         | "is_active"                   | "active"                             |
    | variável      | request_uri                   | ${request_uri}                       |
    | behavior      | {"name": "deny"}              | {"type": "deny"}                     |
    | módulos       | flags waf_enabled, …          | modules: {waf: {enabled: true}, …}   |
    | resposta      | {"results": {...}}            | {"state": "executed", "data": {...}} |

Sobre o envelope da variável na v4: é `${host}`, com **chaves**. O enum do OpenAPI
publicado escreve `$(host)` com parênteses, mas o que a API de fato aceita é a forma com
chaves — conferido contra conta real. Onde o spec e a conta discordam, vale a conta.
A leitura aceita as três formas (crua, `${}` e `$()`) e devolve sempre a crua, para que
uma diferença de escrita não vire uma divergência falsa na conferência.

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

API_VERSIONS = ("v4", "v3")
DEFAULT_API_VERSION = "v4"

DEFAULT_BASE_URLS = {
    "v3": "https://api.azionapi.net",
    "v4": "https://api.azion.com/v4",
}

# compatibilidade com quem importava a constante antiga
DEFAULT_BASE_URL = DEFAULT_BASE_URLS[DEFAULT_API_VERSION]

# Status que valem uma nova tentativa: rate limit e indisponibilidade momentânea.
RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class ApiError(Exception):
    def __init__(self, status: int, message: str, payload: Any = None):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.payload = payload


class TranslationError(Exception):
    """A regra neutra não tem equivalente nesta versão da API.

    Falha alto de propósito: mandar uma regra mal traduzida é pior do que não mandar.
    """


def normalize_api_version(value: Optional[str]) -> str:
    version = str(value or DEFAULT_API_VERSION).strip().lower()
    if version not in API_VERSIONS:
        raise ValueError(f"versão de API desconhecida: {value!r} (use v3 ou v4)")
    return version


def default_base_url(api_version: str) -> str:
    return DEFAULT_BASE_URLS[normalize_api_version(api_version)]


# --------------------------------------------------------------------------------------
# Tradução entre o formato neutro e o formato de fio de cada versão.
#
# São funções de módulo, sem rede e sem token, porque a interface precisa mostrar o JSON
# que será enviado antes de existir qualquer cliente configurado (/api/preview).
# --------------------------------------------------------------------------------------


def bare_variable(value: Any) -> str:
    """`${request_uri}`, `$(request_uri)` ou `request_uri` -> `request_uri`."""
    text = str(value or "").strip()
    if len(text) > 3 and text.startswith(("${", "$(")) and text[-1] in "})":
        return text[2:-1].strip()
    return text


def v4_variable(value: Any) -> str:
    """Envelope da variável na v4: `request_uri` -> `${request_uri}`.

    Chaves, não parênteses. O enum do OpenAPI publicado mostra `$(...)`, mas a conta real
    quer `${...}`. Um único lugar define isso; se um dia a API mudar de ideia, é aqui.
    """
    return "${" + bare_variable(value) + "}"


def rule_to_wire(rule: Dict[str, Any], api_version: str) -> Dict[str, Any]:
    """Regra neutra -> corpo que esta versão da API espera."""
    version = normalize_api_version(api_version)
    if version == "v3":
        # o formato neutro é o da v3; nada a traduzir
        return json.loads(json.dumps(rule))

    criteria = []
    for group in rule.get("criteria") or []:
        out_group = []
        for cond in group or []:
            item = {
                "conditional": cond.get("conditional"),
                "variable": v4_variable(cond.get("variable")),
                "operator": cond.get("operator"),
            }
            if "argument" in cond:
                item["argument"] = cond["argument"]
            out_group.append(item)
        criteria.append(out_group)

    behaviors = []
    for beh in rule.get("behaviors") or []:
        name = beh.get("name") or beh.get("type")
        # A v4 separa behaviors sem argumento (deny, drop) dos que levam argumento
        # (run_function) ou objeto (set_rate_limit, set_waf, set_custom_response), e cada
        # forma tem um schema próprio. O catálogo só oferece deny e drop; se um dia
        # oferecer mais, é aqui que a tradução precisa crescer — e até lá é melhor
        # recusar do que inventar.
        if "argument" in beh or "attributes" in beh:
            raise TranslationError(
                f"o behavior {name!r} leva argumento e ainda não tem tradução para a v4; "
                f"use a v3 ou implemente a tradução em azion.rule_to_wire"
            )
        behaviors.append({"type": name})

    wire: Dict[str, Any] = {
        "name": rule.get("name"),
        # a v4 chama de "active", e o schema é additionalProperties:false — mandar
        # "is_active" junto faz a requisição inteira ser recusada
        "active": bool(rule.get("is_active", True)),
        "criteria": criteria,
        "behaviors": behaviors,
    }
    description = rule.get("description")
    if description:
        wire["description"] = description
    return wire


def rule_from_wire(wire: Dict[str, Any], api_version: str) -> Dict[str, Any]:
    """Regra como a API devolveu -> formato neutro, comparável."""
    version = normalize_api_version(api_version)
    if not isinstance(wire, dict):
        return {}
    if version == "v3":
        rule = json.loads(json.dumps(wire))
        # mesmo na v3 a variável é normalizada: uma regra criada pelo painel pode vir
        # com ${} e não é isso que faz dela diferente da nossa
        for group in rule.get("criteria") or []:
            for cond in group or []:
                if isinstance(cond, dict) and "variable" in cond:
                    cond["variable"] = bare_variable(cond["variable"])
        return rule

    criteria = []
    for group in wire.get("criteria") or []:
        out_group = []
        for cond in group or []:
            if not isinstance(cond, dict):
                continue
            item = {
                "conditional": cond.get("conditional"),
                "variable": bare_variable(cond.get("variable")),
                "operator": cond.get("operator"),
            }
            if "argument" in cond and cond["argument"] is not None:
                item["argument"] = cond["argument"]
            out_group.append(item)
        criteria.append(out_group)

    behaviors = []
    for beh in wire.get("behaviors") or []:
        if not isinstance(beh, dict):
            continue
        item = {"name": beh.get("type") or beh.get("name")}
        # preserva o que veio de behaviors que não sabemos montar, para que a comparação
        # acuse a diferença em vez de fingir que a regra é igual à nossa
        if beh.get("attributes") is not None:
            item["attributes"] = beh["attributes"]
        behaviors.append(item)

    return {
        "id": wire.get("id"),
        "name": wire.get("name"),
        "description": wire.get("description") or "",
        "is_active": bool(wire.get("active", True)),
        "criteria": criteria,
        "behaviors": behaviors,
    }


def firewall_from_wire(firewall: Dict[str, Any], api_version: str) -> Dict[str, Any]:
    """Firewall como a API devolveu -> formato neutro, com as flags de módulo planas."""
    version = normalize_api_version(api_version)
    if not isinstance(firewall, dict):
        return {}
    if version == "v3":
        return firewall

    modules = firewall.get("modules") or {}

    def enabled(name: str) -> bool:
        mod = modules.get(name)
        return bool(mod.get("enabled")) if isinstance(mod, dict) else bool(mod)

    return {
        "id": firewall.get("id"),
        "name": firewall.get("name"),
        "is_active": bool(firewall.get("active", True)),
        "waf_enabled": enabled("waf"),
        "edge_functions_enabled": enabled("functions"),
        "network_protection_enabled": enabled("network_protection"),
    }


# --------------------------------------------------------------------------------------
# Cliente
# --------------------------------------------------------------------------------------


class AzionClient:
    """Base com o HTTP compartilhado. Use `make_client` para obter a versão certa.

    As subclasses definem os caminhos e a tradução; nada de rede vive nelas.
    """

    api_version = DEFAULT_API_VERSION
    accept_header = "application/json"

    def __init__(
        self,
        token: str,
        base_url: Optional[str] = None,
        timeout: int = 30,
        max_retries: int = 5,
        verbose: bool = False,
    ):
        self.token = token
        self.base_url = (base_url or default_base_url(self.api_version)).rstrip("/")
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
            "Accept": self.accept_header,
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

    @staticmethod
    def _unwrap(data: Any) -> Any:
        """Tira o envelope da resposta: `results` na v3, `data` na v4."""
        if isinstance(data, dict):
            for key in ("data", "results"):
                if key in data:
                    return data[key]
        return data

    # -- caminhos, definidos por versão --------------------------------------------------

    def _firewalls_path(self) -> str:
        raise NotImplementedError

    def _network_lists_path(self) -> str:
        raise NotImplementedError

    def _rules_path(self, firewall_id: Any) -> str:
        raise NotImplementedError

    def _rule_path(self, firewall_id: Any, rule_id: Any) -> str:
        raise NotImplementedError

    # -- recursos, em formato neutro -----------------------------------------------------

    def list_firewalls(self) -> List[dict]:
        return [firewall_from_wire(f, self.api_version)
                for f in self.paginate(self._firewalls_path())]

    def list_network_lists(self) -> List[dict]:
        return self.paginate(self._network_lists_path())

    def list_rules(self, firewall_id: Any) -> List[dict]:
        return [rule_from_wire(r, self.api_version)
                for r in self.list_rules_raw(firewall_id)]

    def list_rules_raw(self, firewall_id: Any) -> List[dict]:
        """As regras exatamente como a API devolveu. Só para inspeção (dump_rules.py)."""
        return self.paginate(self._rules_path(firewall_id))

    def create_rule(self, firewall_id: Any, rule: dict) -> dict:
        body = rule_to_wire(rule, self.api_version)
        _, data = self.request("POST", self._rules_path(firewall_id), body=body)
        return rule_from_wire(self._unwrap(data) or {}, self.api_version)

    def update_rule(self, firewall_id: Any, rule_id: Any, rule: dict) -> dict:
        body = rule_to_wire(rule, self.api_version)
        _, data = self.request("PATCH", self._rule_path(firewall_id, rule_id), body=body)
        return rule_from_wire(self._unwrap(data) or {}, self.api_version)

    def delete_rule(self, firewall_id: Any, rule_id: Any) -> None:
        self.request("DELETE", self._rule_path(firewall_id, rule_id))


class V3Client(AzionClient):
    """API v3 — deprecada, mas ainda é o que muitas contas usam."""

    api_version = "v3"
    accept_header = "application/json; version=3"

    def _firewalls_path(self) -> str:
        return "/edge_firewall"

    def _network_lists_path(self) -> str:
        # plural: o singular /network_list devolve 404. Conferido contra a spec oficial
        # (aziontech/azionapi-go-sdk, networklist/api/openapi.yaml).
        return "/network_lists"

    def _rules_path(self, firewall_id: Any) -> str:
        return f"/edge_firewall/{firewall_id}/rules_engine"

    def _rule_path(self, firewall_id: Any, rule_id: Any) -> str:
        return f"/edge_firewall/{firewall_id}/rules_engine/{rule_id}"


class V4Client(AzionClient):
    """API v4 — a atual, sob o namespace /workspace.

    Cuidado ao mexer nos caminhos: na v4, uma rota inexistente responde 204 sem corpo, e
    não 404. Um caminho errado aqui não estoura — devolve "nenhum resultado", que é bem
    pior de perceber.
    """

    api_version = "v4"
    accept_header = "application/json"

    def _firewalls_path(self) -> str:
        return "/workspace/firewalls"

    def _network_lists_path(self) -> str:
        return "/workspace/network_lists"

    def _rules_path(self, firewall_id: Any) -> str:
        return f"/workspace/firewalls/{firewall_id}/request_rules"

    def _rule_path(self, firewall_id: Any, rule_id: Any) -> str:
        return f"/workspace/firewalls/{firewall_id}/request_rules/{rule_id}"


CLIENTS = {"v3": V3Client, "v4": V4Client}


def make_client(
    token: str,
    api_version: str = DEFAULT_API_VERSION,
    base_url: Optional[str] = None,
    timeout: int = 30,
    max_retries: int = 5,
    verbose: bool = False,
) -> AzionClient:
    version = normalize_api_version(api_version)
    return CLIENTS[version](
        token=token,
        base_url=base_url,
        timeout=timeout,
        max_retries=max_retries,
        verbose=verbose,
    )
