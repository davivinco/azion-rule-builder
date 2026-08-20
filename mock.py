#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mock.py — API v3 falsa, para exercitar o console sem tocar numa conta real.

    python3 mock.py            # porta 8099

Token aceito: qualquer um MENOS "ruim" (que devolve 401, para testar a recusa).
A frota cobre os casos interessantes:
  #1 prod-alpha    todos os módulos, já tem uma regra igual à que a UI cria (NOOP)
  #2 prod-beta     todos os módulos, tem a regra com conteúdo divergente (UPDATE)
  #3 prod-gamma    SEM Network Protection (SKIP se a regra usar a variável network)
  #4 staging-delta inativo, sem regras (CREATE)
  #5 flaky-echo    devolve 429 na primeira leitura, para exercitar o retry
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List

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

NEXT_ID = {"v": 900}
FLAKY_HITS = {"v": 0}

RE_RULES = re.compile(r"^/edge_firewall/(\d+)/rules_engine/?$")
RE_RULE = re.compile(r"^/edge_firewall/(\d+)/rules_engine/(\d+)/?$")

# Chaves aceitas dentro de uma condição de criteria. A API real ignora em silêncio o que
# não reconhece — e foi assim que uma regra foi criada sem o valor de comparação, sem
# nenhum erro. Aqui rejeitamos, para que esse tipo de erro apareça no teste.
# Chaves conferidas contra uma conta real via dump_rules.py: o valor chama `argument`.
COND_KEYS_OBRIGATORIAS = {"conditional", "variable", "operator"}
COND_KEYS_OPCIONAIS = {"argument"}
COND_KEYS = COND_KEYS_OBRIGATORIAS | COND_KEYS_OPCIONAIS


def validar_regra(body: dict) -> str:
    """Devolve mensagem de erro, ou string vazia se a regra estiver bem formada."""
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
            desconhecidas = set(cond) - COND_KEYS
            if desconhecidas:
                return (f"condição com campo(s) que a API não reconhece: "
                        f"{', '.join(sorted(desconhecidas))}")
    behaviors = body.get("behaviors")
    if not isinstance(behaviors, list) or not behaviors:
        return "behaviors deve ser uma lista não vazia"
    for beh in behaviors:
        if not isinstance(beh, dict) or "name" not in beh:
            return "cada behavior precisa de name"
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

    def _guard(self) -> bool:
        """Valida Accept e Authorization como a API real faz."""
        accept = self.headers.get("Accept") or ""
        if "version=3" not in accept:
            self._send(400, {"detail": "accept header errado"})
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

    # -- rotas --------------------------------------------------------------------------

    def do_GET(self):  # noqa: N802
        if not self._guard():
            return
        path = self.path.split("?")[0]

        if path.rstrip("/") == "/edge_firewall":
            return self._send(200, {"count": len(FIREWALLS), "total_pages": 1,
                                    "results": FIREWALLS})

        m = RE_RULES.match(path)
        if m:
            fw = int(m.group(1))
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
                rules = RULES.get(fw, [])
                return self._send(200, {"count": len(rules), "total_pages": 1,
                                        "results": json.loads(json.dumps(rules))})

        self._send(404, {"detail": "not found"})

    def do_POST(self):  # noqa: N802
        if not self._guard():
            return
        m = RE_RULES.match(self.path.split("?")[0])
        if not m:
            return self._send(404, {"detail": "not found"})
        fw = int(m.group(1))
        body = self._body()
        erro = validar_regra(body)
        if erro:
            return self._send(400, {"detail": erro})
        with LOCK:
            NEXT_ID["v"] += 1
            rule = dict(body)
            rule["id"] = NEXT_ID["v"]
            rule.setdefault("order", len(RULES.setdefault(fw, [])) + 1)
            RULES[fw].append(rule)
        self._send(201, {"results": rule})

    def do_PATCH(self):  # noqa: N802
        if not self._guard():
            return
        m = RE_RULE.match(self.path.split("?")[0])
        if not m:
            return self._send(404, {"detail": "not found"})
        fw, rid = int(m.group(1)), int(m.group(2))
        body = self._body()
        with LOCK:
            for rule in RULES.get(fw, []):
                if rule["id"] == rid:
                    rule.update(body)
                    return self._send(200, {"results": rule})
        self._send(404, {"detail": "rule not found"})

    def do_DELETE(self):  # noqa: N802
        if not self._guard():
            return
        m = RE_RULE.match(self.path.split("?")[0])
        if not m:
            return self._send(404, {"detail": "not found"})
        fw, rid = int(m.group(1)), int(m.group(2))
        with LOCK:
            before = len(RULES.get(fw, []))
            RULES[fw] = [r for r in RULES.get(fw, []) if r["id"] != rid]
            if len(RULES[fw]) == before:
                return self._send(404, {"detail": "rule not found"})
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    print(f"mock da API v3 em http://127.0.0.1:{PORT}  (token '{BAD_TOKEN}' => 401)")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
