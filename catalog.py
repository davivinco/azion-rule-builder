#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
catalog.py — vocabulário do Rules Engine de Edge Firewall.

Este arquivo é a ÚNICA fonte de verdade sobre quais variáveis, operadores e behaviors
a interface oferece. Se algum identificador estiver errado, corrija aqui e mais nada
precisa mudar.

CONFERIDO em 2026-08-20 contra uma conta real (regras criadas pelo painel da Azion, lidas
de volta pela API com dump_rules.py). Os identificadores abaixo são os que a API de fato
usa — não são suposição.

Dois detalhes que custaram caro e estão registrados aqui para não se perderem:
  - o valor de comparação de uma condição chama `argument`, NÃO `input_value`. Enviar o
    nome errado faz a API aceitar o POST com 201 e gravar a condição SEM o valor.
  - a variável vai crua (`request_uri`), sem envolver em `${}`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

# --------------------------------------------------------------------------------------
# Variáveis de critério
#
# required_module: módulo que precisa estar habilitado no firewall alvo para a variável
# funcionar. None = funciona em qualquer firewall.
# --------------------------------------------------------------------------------------

CRITERIA_VARIABLES: List[Dict[str, Any]] = [
    {"id": "request_uri",   "label": "Request URI",   "required_module": None,
     "hint": "Caminho da requisição, começando com /. Ex.: /test.php"},
    {"id": "host",          "label": "Host",          "required_module": None,
     "hint": "Domínio da requisição. Ex.: www.exemplo.com"},
    {"id": "request_method", "label": "Request Method", "required_module": None,
     "hint": "Método HTTP. Ex.: GET, POST"},
    {"id": "request_args",  "label": "Request Args",  "required_module": None,
     "hint": "Query string, sem o ?. Ex.: id=1&debug=true"},
    {"id": "scheme",        "label": "Scheme",        "required_module": None,
     "hint": "Protocolo. Ex.: http, https"},
    {"id": "header_accept", "label": "Header Accept", "required_module": None,
     "hint": "Conteúdo do cabeçalho Accept"},
    {"id": "header_accept_encoding", "label": "Header Accept Encoding", "required_module": None,
     "hint": "Conteúdo do cabeçalho Accept-Encoding"},
    {"id": "header_accept_language", "label": "Header Accept Language", "required_module": None,
     "hint": "Conteúdo do cabeçalho Accept-Language"},
    {"id": "header_cookie", "label": "Header Cookie", "required_module": None,
     "hint": "Conteúdo do cabeçalho Cookie"},
    {"id": "header_origin", "label": "Header Origin", "required_module": None,
     "hint": "Conteúdo do cabeçalho Origin"},
    {"id": "header_referer", "label": "Header Referer", "required_module": None,
     "hint": "Conteúdo do cabeçalho Referer"},
    {"id": "header_user_agent", "label": "Header User Agent", "required_module": None,
     "hint": "Conteúdo do cabeçalho User-Agent"},
    {"id": "network",       "label": "Network",       "required_module": "network_protection_enabled",
     "hint": "Lista de rede/ASN. Exige Network Protection no firewall alvo."},
]

# --------------------------------------------------------------------------------------
# Operadores
#
# needs_value=False -> o operador não recebe `argument` (a UI esconde o campo).
# regex=True        -> o valor é interpretado como expressão regular.
# value_type        -> "text" ou "int". Os operadores de lista recebem o ID numérico de
#                      uma Network List, não texto.
# --------------------------------------------------------------------------------------

OPERATORS: List[Dict[str, Any]] = [
    {"id": "is_equal",             "label": "is equal",               "needs_value": True,  "regex": False, "value_type": "text"},
    {"id": "is_not_equal",         "label": "is not equal",           "needs_value": True,  "regex": False, "value_type": "text"},
    {"id": "starts_with",          "label": "starts with",            "needs_value": True,  "regex": False, "value_type": "text"},
    {"id": "does_not_start_with",  "label": "does not start with",    "needs_value": True,  "regex": False, "value_type": "text"},
    {"id": "matches",              "label": "matches (regex)",        "needs_value": True,  "regex": True,  "value_type": "text"},
    {"id": "does_not_match",       "label": "does not match (regex)", "needs_value": True,  "regex": True,  "value_type": "text"},
    {"id": "exists",               "label": "exists",                 "needs_value": False, "regex": False, "value_type": None},
    {"id": "does_not_exist",       "label": "does not exist",         "needs_value": False, "regex": False, "value_type": None},
    {"id": "is_in_list",           "label": "is in list (Network List)",     "needs_value": True, "regex": False, "value_type": "int"},
    {"id": "is_not_in_list",       "label": "is not in list (Network List)", "needs_value": True, "regex": False, "value_type": "int"},
]

# --------------------------------------------------------------------------------------
# Behaviors
# --------------------------------------------------------------------------------------

BEHAVIORS: List[Dict[str, Any]] = [
    {"id": "deny", "label": "Deny (403)", "required_module": None,
     "description": "Responde 403 Forbidden. O cliente recebe uma resposta explícita."},
    {"id": "drop", "label": "Drop (fecha conexão)", "required_module": None,
     "description": "Encerra a conexão sem resposta. O cliente vê um timeout."},
]

# Como a condição se encadeia com a anterior, dentro do mesmo grupo de criteria.
# "and" tem precedência implícita sobre "or" (mesmo comportamento do Rules Engine da Azion).
CONDITIONALS: List[Dict[str, Any]] = [
    {"id": "and", "label": "E"},
    {"id": "or", "label": "OU"},
]

# --------------------------------------------------------------------------------------
# Índices e helpers
# --------------------------------------------------------------------------------------

VARIABLES_BY_ID = {v["id"]: v for v in CRITERIA_VARIABLES}
OPERATORS_BY_ID = {o["id"]: o for o in OPERATORS}
BEHAVIORS_BY_ID = {b["id"]: b for b in BEHAVIORS}
CONDITIONALS_BY_ID = {c["id"]: c for c in CONDITIONALS}

MODULE_LABELS = {
    "waf_enabled": "WAF",
    "edge_functions_enabled": "Edge Functions",
    "network_protection_enabled": "Network Protection",
}


def as_json() -> Dict[str, Any]:
    """Catálogo no formato que a interface consome."""
    return {
        "variables": CRITERIA_VARIABLES,
        "operators": OPERATORS,
        "behaviors": BEHAVIORS,
        "conditionals": CONDITIONALS,
        "module_labels": MODULE_LABELS,
    }


def required_modules(rule: Dict[str, Any]) -> List[str]:
    """Módulos que o firewall alvo precisa ter habilitados para esta regra funcionar."""
    needed = set()
    for group in rule.get("criteria") or []:
        for cond in group:
            var = VARIABLES_BY_ID.get(str(cond.get("variable")))
            if var and var["required_module"]:
                needed.add(var["required_module"])
    for beh in rule.get("behaviors") or []:
        spec = BEHAVIORS_BY_ID.get(str(beh.get("name")))
        if spec and spec["required_module"]:
            needed.add(spec["required_module"])
    return sorted(needed)


def missing_modules(rule: Dict[str, Any], firewall: Dict[str, Any]) -> List[str]:
    """Dos módulos exigidos, quais estão desligados neste firewall."""
    return [m for m in required_modules(rule) if not firewall.get(m)]
