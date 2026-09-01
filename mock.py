#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mock.py — API falsa da Azion, nas duas versões, para exercitar o console sem tocar numa
conta real.

    python3 mock.py            # porta 8099, atende v3 e v4

O mesmo endereço serve as duas versões, cada uma na sua família de caminhos:

    v3   /edge_firewall, /edge_firewall/{id}/rules_engine, /network_lists
    v4   /workspace/firewalls, /workspace/firewalls/{id}/request_rules,
         /workspace/network_lists           (o prefixo /v4 é aceito e ignorado)

Por isso `--base-url http://127.0.0.1:8099` funciona nas duas, e dá para trocar de versão
pela tela sem reiniciar nada.

Token aceito: qualquer um MENOS "ruim" (que devolve 401, para testar a recusa).
A frota cobre os casos interessantes:
  #1 prod-alpha    todos os módulos, já tem uma regra igual à que a UI cria (NOOP)
  #2 prod-beta     todos os módulos, tem a regra com conteúdo divergente (UPDATE)
  #3 prod-gamma    SEM Network Protection (SKIP se a regra usar a variável network)
  #4 staging-delta inativo, sem regras (CREATE)
  #5 flaky-echo    devolve 429 na primeira leitura, para exercitar o retry

O estado é guardado no formato da v3 e traduzido na saída, do mesmo jeito que o cliente
faz na entrada. Assim as duas versões enxergam a mesma frota: criar uma regra na v4 e
reler na v3 mostra a mesma regra.
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

PORT = 8099
BAD_TOKEN = "ruim"

LOCK = threading.Lock()

FIREWALLS: List[Dict[str, Any]] = [
    {"id": 1, "name": "prod-alpha", "is_active": True, "waf_enabled": True,
     "edge_functions_enabled": True, "network_protection_enabled": True, "domains": []},
    {"id": 2, "name": "prod-beta", "is_active": True, "waf_enabled": True,
     "edge_functions_enabled": True, "network_protection_enabled": True, "domains": []},
    {"id": 3, "name": "prod-gamma", "is_active": True, "waf_enabled": False,
     "edge_functions_enabled": False, "network_protection_enabled": False, "domains": []},
    {"id": 4, "name": "staging-delta", "is_active": False, "waf_enabled": True,
     "edge_functions_enabled": True, "network_protection_enabled": True, "domains": []},
    {"id": 5, "name": "flaky-echo", "is_active": True, "waf_enabled": True,
     "edge_functions_enabled": True, "network_protection_enabled": True, "domains": []},
]

# regra idêntica à que a UI monta para "Request URI is equal /test.php -> Deny"
_BLOCK_TEST_PHP = {
    "id": 101, "name": "[GLOBAL] Block test.php", "description": "", "is_active": True, "order": 1,
    "criteria": [[{"conditional": "if", "variable": "request_uri",
                   "operator": "is_equal", "argument": "/test.php"}]],
    "behaviors": [{"name": "deny"}],
}
# mesma regra, porém divergente (operador diferente) -> deve virar UPDATE com diff
_BLOCK_TEST_PHP_DIVERGENTE = {
    "id": 201, "name": "[GLOBAL] Block test.php", "description": "versão antiga",
    "is_active": True, "order": 1,
    "criteria": [[{"conditional": "if", "variable": "request_uri",
                   "operator": "starts_with", "argument": "/test"}]],
    "behaviors": [{"name": "deny"}],
}

RULES: Dict[int, List[Dict[str, Any]]] = {
    1: [json.loads(json.dumps(_BLOCK_TEST_PHP))],
    2: [json.loads(json.dumps(_BLOCK_TEST_PHP_DIVERGENTE))],
    3: [],
    4: [],
    5: [],
}

# mesma forma que a API real devolve: id, name, list_type
NETWORK_LISTS: List[Dict[str, Any]] = [
    {"id": 55732, "name": "Paises", "list_type": "countries", "last_editor": "mock"},
    {"id": 2, "name": "Azion IP Tor Exit Nodes", "list_type": "ip_cidr", "last_editor": "Azion"},
]

NEXT_ID = {"v": 900}
FLAKY_HITS = {"v": 0}

ROUTES = {
    "v3": {
        "firewalls": re.compile(r"^/edge_firewall/?$"),
        "network_lists": re.compile(r"^/network_lists/?$"),
        "rules": re.compile(r"^/edge_firewall/(\d+)/rules_engine/?$"),
        "rule": re.compile(r"^/edge_firewall/(\d+)/rules_engine/(\d+)/?$"),
    },
    "v4": {
        "firewalls": re.compile(r"^/workspace/firewalls/?$"),
        "network_lists": re.compile(r"^/workspace/network_lists/?$"),
        "rules": re.compile(r"^/workspace/firewalls/(\d+)/request_rules/?$"),
        "rule": re.compile(r"^/workspace/firewalls/(\d+)/request_rules/(\d+)/?$"),
    },
}


def match_route(path: str) -> Tuple[Optional[str], Optional[str], Tuple[str, ...]]:
    """(versão, recurso, grupos) para o caminho pedido."""
    if path.startswith("/v4/"):
        path = path[3:]
    for version, routes in ROUTES.items():
        for resource, pattern in routes.items():
            m = pattern.match(path)
            if m:
                return version, resource, m.groups()
    return None, None, ()


# --------------------------------------------------------------------------------------
# Tradução para o formato de fio de cada versão. Espelha o que azion.py faz do outro lado.
# --------------------------------------------------------------------------------------


def firewall_out(fw: Dict[str, Any], version: str) -> Dict[str, Any]:
    if version == "v3":
        return fw
    return {
        "id": fw["id"], "name": fw["name"], "active": fw["is_active"],
        "last_editor": "mock", "last_modified": "2026-01-01T00:00:00Z",
        "product_version": "1.0", "debug": False,
        "modules": {
            "ddos_protection": {"enabled": True},
            "waf": {"enabled": fw["waf_enabled"]},
            "functions": {"enabled": fw["edge_functions_enabled"]},
            "network_protection": {"enabled": fw["network_protection_enabled"]},
        },
    }


def rule_out(rule: Dict[str, Any], version: str) -> Dict[str, Any]:
    if version == "v3":
        return json.loads(json.dumps(rule))
    criteria = []
    for group in rule.get("criteria") or []:
        criteria.append([
            {k: ("${" + str(v) + "}" if k == "variable" else v) for k, v in cond.items()}
            for cond in group
        ])
    return {
        "id": rule["id"], "name": rule["name"],
        "description": rule.get("description", ""),
        "active": rule.get("is_active", True),
        "order": rule.get("order", 0),
        "last_editor": "mock", "last_modified": "2026-01-01T00:00:00Z",
        "criteria": criteria,
        "behaviors": [{"type": b.get("name")} for b in rule.get("behaviors") or []],
    }


def rule_in(body: Dict[str, Any], version: str) -> Dict[str, Any]:
    """Corpo recebido -> formato interno (v3). Assume que já passou pela validação."""
    if version == "v3":
        return json.loads(json.dumps(body))
    criteria = []
    for group in body.get("criteria") or []:
        criteria.append([
            {k: (str(v)[2:-1] if k == "variable" else v) for k, v in cond.items()}
            for cond in group
        ])
    return {
        "name": body.get("name"),
        "description": body.get("description", ""),
        "is_active": body.get("active", True),
        "criteria": criteria,
        "behaviors": [{"name": b.get("type")} for b in body.get("behaviors") or []],
    }


# --------------------------------------------------------------------------------------
# Validação
#
# A API real ignora em silêncio o que não reconhece — e foi assim que uma regra foi criada
# sem o valor de comparação, sem nenhum erro. Aqui rejeitamos, para que esse tipo de erro
# apareça no teste em vez de em produção.
# --------------------------------------------------------------------------------------

COND_KEYS_OBRIGATORIAS = {"conditional", "variable", "operator"}
COND_KEYS = COND_KEYS_OBRIGATORIAS | {"argument"}

# a v4 declara additionalProperties:false; mandar "is_active" junto de "active" é erro
RULE_KEYS = {
    "v3": {"name", "description", "is_active", "criteria", "behaviors"},
    "v4": {"name", "description", "active", "criteria", "behaviors"},
}
ATIVO_KEY = {"v3": "is_active", "v4": "active"}
BEHAVIOR_KEY = {"v3": "name", "v4": "type"}

# na v4 a variável vai envolvida em chaves: ${host}. Parênteses são recusados aqui de
# propósito — foi o erro que o enum do OpenAPI publicado induz.
RE_V4_VAR = re.compile(r"^\$\{[a-z_]+\}$")


def validar_regra(body: dict, version: str) -> str:
    """Devolve mensagem de erro, ou string vazia se a regra estiver bem formada."""
    desconhecidas = set(body) - RULE_KEYS[version]
    if desconhecidas:
        return (f"a {version} não reconhece o(s) campo(s): "
                f"{', '.join(sorted(desconhecidas))}")
    if not str(body.get("name") or "").strip():
        return "name é obrigatório"

    criteria = body.get("criteria")
    if not isinstance(criteria, list) or not criteria:
        return "criteria deve ser uma lista não vazia"
    for grupo in criteria:
        if not isinstance(grupo, list) or not grupo:
            return "cada grupo de criteria deve ser uma lista não vazia"
        for cond in grupo:
            if not isinstance(cond, dict):
                return "cada condição deve ser um objeto"
            faltando = COND_KEYS_OBRIGATORIAS - set(cond)
            if faltando:
                return "condição sem os campos: " + ", ".join(sorted(faltando))
            sobrando = set(cond) - COND_KEYS
            if sobrando:
                return (f"condição com campo(s) que a API não reconhece: "
                        f"{', '.join(sorted(sobrando))}")
            variable = str(cond.get("variable") or "")
            if version == "v4" and not RE_V4_VAR.match(variable):
                return (f"a v4 espera a variável no formato ${{nome}}; recebi {variable!r}")
            if version == "v3" and not re.match(r"^[a-z_]+$", variable):
                return (f"a v3 espera a variável crua, sem envelope; recebi {variable!r}")

    behaviors = body.get("behaviors")
    if not isinstance(behaviors, list) or not behaviors:
        return "behaviors deve ser uma lista não vazia"
    chave = BEHAVIOR_KEY[version]
    for beh in behaviors:
        if not isinstance(beh, dict) or chave not in beh:
            return f"na {version}, cada behavior precisa de {chave!r}"
        sobrando = set(beh) - {chave}
        if sobrando:
            return (f"behavior com campo(s) que a {version} não reconhece: "
                    f"{', '.join(sorted(sobrando))}")
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    # -- helpers ------------------------------------------------------------------------

    def _send(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, items: List[dict]) -> Dict[str, Any]:
        return {"count": len(items), "total_pages": 1, "page": 1,
                "page_size": 100, "results": items}

    def _guard(self, version: str) -> bool:
        """Valida Accept e Authorization como a API real faz."""
        accept = self.headers.get("Accept") or ""
        if version == "v3" and "version=3" not in accept:
            self._send(400, {"detail": "accept header errado: a v3 exige version=3"})
            return False
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Token "):
            self._send(401, {"detail": "sem Authorization"})
            return False
        if auth.split(" ", 1)[1] == BAD_TOKEN:
            self._send(401, {"detail": "Invalid token"})
            return False
        return True

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            return {}

    def _route(self):
        return match_route(self.path.split("?")[0])

    def _not_found(self, version: Optional[str]) -> None:
        # a v4 responde 204 sem corpo em rota inexistente, e não 404 — reproduzido aqui
        # de propósito, porque é o comportamento que esconde um caminho errado
        if version == "v4":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._send(404, {"detail": "not found"})

    # -- rotas --------------------------------------------------------------------------

    def do_GET(self):  # noqa: N802
        version, resource, groups = self._route()
        if not version:
            return self._not_found(None)
        if not self._guard(version):
            return

        if resource == "firewalls":
            return self._send(200, self._page([firewall_out(f, version) for f in FIREWALLS]))

        if resource == "network_lists":
            return self._send(200, self._page(NETWORK_LISTS))

        if resource == "rules":
            fw = int(groups[0])
            # o flaky-echo devolve 429 na primeira leitura, para exercitar o backoff
            if fw == 5:
                with LOCK:
                    FLAKY_HITS["v"] += 1
                    if FLAKY_HITS["v"] == 1:
                        self.send_response(429)
                        self.send_header("Retry-After", "1")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
            with LOCK:
                rules = [rule_out(r, version) for r in RULES.get(fw, [])]
            return self._send(200, self._page(rules))

        return self._not_found(version)

    def do_POST(self):  # noqa: N802
        version, resource, groups = self._route()
        if not version or resource != "rules":
            return self._not_found(version)
        if not self._guard(version):
            return

        fw = int(groups[0])
        body = self._body()
        erro = validar_regra(body, version)
        if erro:
            return self._send(400, {"detail": erro})
        with LOCK:
            NEXT_ID["v"] += 1
            rule = rule_in(body, version)
            rule["id"] = NEXT_ID["v"]
            rule["order"] = len(RULES.setdefault(fw, [])) + 1
            RULES[fw].append(rule)
            saida = rule_out(rule, version)
        if version == "v4":
            return self._send(201, {"state": "executed", "data": saida})
        self._send(201, {"results": saida})

    def do_PATCH(self):  # noqa: N802
        version, resource, groups = self._route()
        if not version or resource != "rule":
            return self._not_found(version)
        if not self._guard(version):
            return

        fw, rid = int(groups[0]), int(groups[1])
        body = self._body()
        erro = validar_regra(body, version)
        if erro:
            return self._send(400, {"detail": erro})
        with LOCK:
            for rule in RULES.get(fw, []):
                if rule["id"] == rid:
                    rule.update(rule_in(body, version))
                    saida = rule_out(rule, version)
                    break
            else:
                return self._send(404, {"detail": "rule not found"})
        if version == "v4":
            return self._send(200, {"state": "executed", "data": saida})
        self._send(200, {"results": saida})

    def do_DELETE(self):  # noqa: N802
        version, resource, groups = self._route()
        if not version or resource != "rule":
            return self._not_found(version)
        if not self._guard(version):
            return

        fw, rid = int(groups[0]), int(groups[1])
        with LOCK:
            before = len(RULES.get(fw, []))
            RULES[fw] = [r for r in RULES.get(fw, []) if r["id"] != rid]
            if len(RULES[fw]) == before:
                return self._send(404, {"detail": "rule not found"})
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    print(f"mock da API da Azion em http://127.0.0.1:{PORT}  (token '{BAD_TOKEN}' => 401)")
    print("  v3: /edge_firewall …    v4: /workspace/firewalls …  (prefixo /v4 opcional)")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
