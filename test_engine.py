#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_engine.py — testes do motor, sem rede. `python3 test_engine.py`

Cobre o que quebra silenciosamente: forma do JSON enviado à API, idempotência por nome,
decisão de pular firewall sem o módulo, e a garantia de que `plan` não escreve.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List

import azion
import catalog
import engine

FAILS: List[str] = []


def check(label: str, cond: bool, extra: Any = "") -> None:
    print(("  ok    " if cond else "  FALHA ") + label + ("" if cond else f"  <- {extra}"))
    if not cond:
        FAILS.append(label)


class FakeClient:
    """Cliente falso que registra toda escrita, para provar que plan não escreve."""

    def __init__(self, rules_by_fw: Dict[Any, List[dict]]):
        self.rules = rules_by_fw
        self.writes: List[str] = []

    def list_rules(self, fw_id):
        return [dict(r) for r in self.rules.get(fw_id, [])]

    def create_rule(self, fw_id, body):
        self.writes.append(f"create:{fw_id}")
        return body

    def update_rule(self, fw_id, rule_id, body):
        self.writes.append(f"update:{fw_id}:{rule_id}")
        return body

    def delete_rule(self, fw_id, rule_id):
        self.writes.append(f"delete:{fw_id}:{rule_id}")


SPEC = {
    "name": "[GLOBAL] Block test.php",
    "description": "",
    "is_active": True,
    "conditions": [{"variable": "request_uri", "operator": "is_equal", "value": "/test.php"}],
    "behavior": "deny",
}

FW_FULL = {"id": 1, "name": "prod-alpha", "is_active": True, "waf_enabled": True,
           "edge_functions_enabled": True, "network_protection_enabled": True}
FW_NO_NET = {"id": 3, "name": "prod-gamma", "is_active": True, "waf_enabled": False,
             "edge_functions_enabled": False, "network_protection_enabled": False}


print("build_rule")
rule = engine.build_rule(SPEC)
check("criteria é lista de listas", isinstance(rule["criteria"], list)
      and isinstance(rule["criteria"][0], list), rule["criteria"])
check("primeira condição usa conditional 'if'",
      rule["criteria"][0][0]["conditional"] == "if", rule["criteria"][0][0])
check("condição carrega variable/operator/argument",
      rule["criteria"][0][0]["variable"] == "request_uri"
      and rule["criteria"][0][0]["operator"] == "is_equal"
      and rule["criteria"][0][0]["argument"] == "/test.php")
check("valor vai em 'argument', NUNCA em 'input_value' (regressão do bug de 20/08)",
      "argument" in rule["criteria"][0][0] and "input_value" not in rule["criteria"][0][0],
      rule["criteria"][0][0])
check("variável vai crua, sem ${}",
      rule["criteria"][0][0]["variable"] == "request_uri", rule["criteria"][0][0])
check("behavior deny sem chave argument",
      rule["behaviors"] == [{"name": "deny"}], rule["behaviors"])
check("descrição legível",
      engine.describe_rule(rule) == 'Se Request URI is equal "/test.php", então Deny (403)',
      engine.describe_rule(rule))

print("\nbuild_rule — validação")
for label, bad in [
    ("nome vazio é recusado", {**SPEC, "name": "  "}),
    ("sem condição é recusado", {**SPEC, "conditions": []}),
    ("behavior inválido é recusado", {**SPEC, "behavior": "explodir"}),
    ("variável inválida é recusada",
     {**SPEC, "conditions": [{"variable": "nao_existe", "operator": "is_equal", "value": "x"}]}),
    ("operador inválido é recusado",
     {**SPEC, "conditions": [{"variable": "host", "operator": "nao_existe", "value": "x"}]}),
    ("valor vazio em operador que exige valor é recusado",
     {**SPEC, "conditions": [{"variable": "host", "operator": "is_equal", "value": "   "}]}),
]:
    try:
        engine.build_rule(bad)
        check(label, False, "aceitou o que deveria recusar")
    except engine.ValidationError:
        check(label, True)

print("\noperador sem valor")
r = engine.build_rule({**SPEC, "conditions": [{"variable": "header_cookie", "operator": "exists"}]})
check("'exists' não emite argument", "argument" not in r["criteria"][0][0], r["criteria"][0][0])

print("\nmúltiplas condições")
r2 = engine.build_rule({**SPEC, "conditions": [
    {"variable": "request_uri", "operator": "is_equal", "value": "/test.php"},
    {"variable": "request_method", "operator": "is_equal", "value": "POST"},
]})
conds = r2["criteria"][0]
check("segunda condição encadeia com 'and' por padrão", conds[1]["conditional"] == "and", conds[1])
check("ambas ficam no mesmo grupo (AND)", len(r2["criteria"]) == 1 and len(conds) == 2)

r2_or = engine.build_rule({**SPEC, "conditions": [
    {"variable": "request_uri", "operator": "is_equal", "value": "/test.php"},
    {"variable": "request_method", "operator": "is_equal", "value": "POST", "conditional": "or"},
]})
conds_or = r2_or["criteria"][0]
check("segunda condição pode encadear com 'or'", conds_or[1]["conditional"] == "or", conds_or[1])
check("descrição mistura 'e'/'ou' conforme o conditional real",
      engine.describe_rule(r2_or)
      == 'Se Request URI is equal "/test.php" ou Request Method is equal "POST", então Deny (403)',
      engine.describe_rule(r2_or))
try:
    engine.build_rule({**SPEC, "conditions": [
        {"variable": "request_uri", "operator": "is_equal", "value": "/test.php"},
        {"variable": "request_method", "operator": "is_equal", "value": "POST", "conditional": "xor"},
    ]})
    check("conditional desconhecido é recusado", False, "aceitou 'xor'")
except engine.ValidationError:
    check("conditional desconhecido é recusado", True)

print("\noperadores de lista (argument numérico)")
rl = engine.build_rule({**SPEC, "conditions": [
    {"variable": "network", "operator": "is_in_list", "value": "47716"}]})
check("is_in_list converte o valor para inteiro",
      rl["criteria"][0][0]["argument"] == 47716
      and isinstance(rl["criteria"][0][0]["argument"], int), rl["criteria"][0][0])
try:
    engine.build_rule({**SPEC, "conditions": [
        {"variable": "network", "operator": "is_in_list", "value": "nao-numerico"}]})
    check("is_in_list recusa valor não numérico", False, "aceitou texto")
except engine.ValidationError:
    check("is_in_list recusa valor não numérico", True)

print("\nmódulos exigidos")
r3 = engine.build_rule({**SPEC, "conditions": [
    {"variable": "network", "operator": "is_equal", "value": "9999"}]})
check("variável network exige Network Protection",
      catalog.required_modules(r3) == ["network_protection_enabled"], catalog.required_modules(r3))
check("request_uri não exige módulo", catalog.required_modules(rule) == [])
check("detecta módulo faltando no alvo",
      catalog.missing_modules(r3, FW_NO_NET) == ["network_protection_enabled"])
check("não acusa módulo faltando quando está ligado",
      catalog.missing_modules(r3, FW_FULL) == [])

print("\nplan — decisões")
cli = FakeClient({1: [], 2: [dict(rule, id=201)], 3: []})

p = engine.plan_for_firewall(cli, FW_FULL, rule)
check("firewall sem a regra => CREATE", p["action"] == "CREATE", p)

p = engine.plan_for_firewall(cli, {**FW_FULL, "id": 2}, rule)
check("regra idêntica => NOOP (idempotente)", p["action"] == "NOOP", p)

divergente = dict(rule)
divergente = {**rule, "description": "outra coisa"}
cli2 = FakeClient({2: [dict(divergente, id=201)]})
p = engine.plan_for_firewall(cli2, {**FW_FULL, "id": 2}, rule)
check("regra divergente => UPDATE", p["action"] == "UPDATE", p)
check("UPDATE traz diff do campo alterado", "description" in p["diff"], p["diff"])
check("UPDATE guarda o id da regra existente", p["existing_rule_id"] == 201)

p = engine.plan_for_firewall(cli, FW_NO_NET, r3)
check("módulo desabilitado => SKIP", p["action"] == "SKIP", p)
check("SKIP explica o motivo", "Network Protection" in p["reason"], p["reason"])

print("\nplan — modo remoção")
p = engine.plan_for_firewall(cli, {**FW_FULL, "id": 2}, rule, remove=True)
check("remoção com regra presente => DELETE", p["action"] == "DELETE", p)
p = engine.plan_for_firewall(cli, FW_FULL, rule, remove=True)
check("remoção sem a regra => NOOP", p["action"] == "NOOP", p)

print("\nplan — modo alteração")
p = engine.plan_for_firewall(cli, {**FW_FULL, "id": 2}, rule, update_only=True)
check("alteração com regra idêntica presente => NOOP (não recria)", p["action"] == "NOOP", p)
p = engine.plan_for_firewall(cli2, {**FW_FULL, "id": 2}, rule, update_only=True)
check("alteração com regra divergente presente => UPDATE", p["action"] == "UPDATE", p)
p = engine.plan_for_firewall(cli, FW_FULL, rule, update_only=True)
check("alteração sem a regra => SKIP (nunca cria)", p["action"] == "SKIP", p)
check("SKIP de alteração explica que não cria", "não cria" in p["reason"], p["reason"])

print("\nplan NUNCA escreve")
check("nenhuma escrita durante os plans acima", cli.writes == [] and cli2.writes == [],
      cli.writes + cli2.writes)

print("\nSKIP e NOOP não escrevem no apply")
cli3 = FakeClient({})
engine.apply_plan(cli3, {"firewall_id": 3, "firewall_name": "x", "action": "SKIP",
                         "existing_rule_id": None}, rule)
engine.apply_plan(cli3, {"firewall_id": 3, "firewall_name": "x", "action": "NOOP",
                         "existing_rule_id": None}, rule)
check("SKIP/NOOP não geram chamada de escrita", cli3.writes == [], cli3.writes)

out = engine.apply_plan(cli3, {"firewall_id": 1, "firewall_name": "a", "action": "CREATE",
                               "existing_rule_id": None}, rule)
check("CREATE escreve", cli3.writes == ["create:1"] and out["status"] == "ok", cli3.writes)

print("\nerro da API vira ERROR sem derrubar o job")
class BoomClient(FakeClient):
    def list_rules(self, fw_id):
        from azion import ApiError
        raise ApiError(403, "sem permissão")

p = engine.plan_for_firewall(BoomClient({}), FW_FULL, rule)
check("falha na leitura => action ERROR", p["action"] == "ERROR", p)
check("mensagem do erro é preservada", "403" in str(p["error"]), p["error"])

print("\nconferência por releitura")
# Reproduz o bug de 20/08: a API aceita o POST e grava a condição SEM o valor.
# Sem esta conferência, isso passa como sucesso.
def sem_argumento(r):
    copia = json.loads(json.dumps(r))
    for grupo in copia["criteria"]:
        for cond in grupo:
            cond.pop("argument", None)
    return copia

plan_ok = {"firewall_id": 1, "firewall_name": "prod-alpha"}
cli_mentiroso = FakeClient({1: [dict(sem_argumento(rule), id=1)]})
v = engine.verify_applied(cli_mentiroso, plan_ok, rule)
check("detecta que a API gravou sem o valor da condição", not v["ok"], v)
check("aponta o campo divergente", "criteria" in v["diff"], v["diff"])
check("explica o problema", "diferente do enviado" in (v["problem"] or ""), v["problem"])

cli_honesto = FakeClient({1: [dict(json.loads(json.dumps(rule)), id=1)]})
v = engine.verify_applied(cli_honesto, plan_ok, rule)
check("aprova quando a API gravou igual", v["ok"], v)

cli_vazio = FakeClient({1: []})
v = engine.verify_applied(cli_vazio, plan_ok, rule)
check("detecta regra ausente depois do apply", not v["ok"] and "não está" in v["problem"], v)

v = engine.verify_applied(cli_vazio, plan_ok, rule, removed=True)
check("remoção conferida: ausente é o esperado", v["ok"], v)
v = engine.verify_applied(cli_honesto, plan_ok, rule, removed=True)
check("remoção conferida: presente é problema", not v["ok"], v)

print("\ntradução v3 — o formato neutro é o da v3, sem tradução")
w3 = azion.rule_to_wire(rule, "v3")
check("v3 recebe a regra neutra sem alteração", w3 == rule, w3)
check("v3 mantém is_active", w3.get("is_active") is True, w3)
check("v3 mantém behaviors com 'name'", w3["behaviors"] == [{"name": "deny"}], w3["behaviors"])
check("v3 mantém a variável crua",
      w3["criteria"][0][0]["variable"] == "request_uri", w3["criteria"][0][0])

print("\ntradução v4 — o que muda no fio")
w4 = azion.rule_to_wire(rule, "v4")
check("v4 usa 'active', não 'is_active'",
      w4.get("active") is True and "is_active" not in w4, w4)
check("v4 envolve a variável em ${ } — chaves, não parênteses",
      w4["criteria"][0][0]["variable"] == "${request_uri}", w4["criteria"][0][0])
check("v4 NÃO usa parênteses (o que o enum do OpenAPI publicado sugere)",
      "$(" not in w4["criteria"][0][0]["variable"], w4["criteria"][0][0])
check("v4 usa behaviors com 'type', não 'name'",
      w4["behaviors"] == [{"type": "deny"}], w4["behaviors"])
check("v4 mantém o valor em 'argument'",
      w4["criteria"][0][0]["argument"] == "/test.php", w4["criteria"][0][0])
check("v4 mantém o conditional 'if' na primeira condição",
      w4["criteria"][0][0]["conditional"] == "if", w4["criteria"][0][0])
check("v4 não emite chaves que o schema recusa (additionalProperties:false)",
      set(w4) <= {"name", "description", "active", "criteria", "behaviors"}, sorted(w4))
w4_sem_valor = azion.rule_to_wire(
    engine.build_rule({**SPEC, "conditions": [
        {"variable": "header_cookie", "operator": "exists"}]}), "v4")
check("v4 não inventa argument para operador que não usa valor",
      "argument" not in w4_sem_valor["criteria"][0][0], w4_sem_valor["criteria"][0][0])

print("\ntradução v4 — volta do fio para o neutro")
# como a API v4 devolveria a regra que acabamos de mandar
eco_v4 = {**w4, "id": 77, "order": 3, "last_editor": "alguem",
          "last_modified": "2026-01-01T00:00:00Z"}
de_volta = azion.rule_from_wire(eco_v4, "v4")
check("volta com is_active", de_volta["is_active"] is True, de_volta)
check("volta com a variável crua",
      de_volta["criteria"][0][0]["variable"] == "request_uri", de_volta["criteria"][0][0])
check("volta com behaviors em 'name'", de_volta["behaviors"] == [{"name": "deny"}],
      de_volta["behaviors"])
check("volta preservando o id (necessário para UPDATE/DELETE)", de_volta["id"] == 77, de_volta)
check("ida e volta pela v4 não muda a regra — logo NOOP, e não UPDATE eterno",
      engine.diff(de_volta, rule) == {}, engine.diff(de_volta, rule))

print("\ntradução v4 — envelope da variável não vira divergência falsa")
for escrita in ("${request_uri}", "$(request_uri)", "request_uri"):
    eco = json.loads(json.dumps(eco_v4))
    eco["criteria"][0][0]["variable"] = escrita
    check(f"variável escrita como {escrita} é lida como request_uri",
          engine.diff(azion.rule_from_wire(eco, "v4"), rule) == {}, escrita)
# a v3 também normaliza: uma regra criada pelo painel pode vir com ${}
eco_v3 = json.loads(json.dumps(dict(rule, id=9)))
eco_v3["criteria"][0][0]["variable"] = "${request_uri}"
check("v3 também normaliza a variável na leitura",
      engine.diff(azion.rule_from_wire(eco_v3, "v3"), rule) == {},
      azion.rule_from_wire(eco_v3, "v3"))

print("\ntradução v4 — o que NÃO tem equivalente falha alto")
try:
    azion.rule_to_wire({**rule, "behaviors": [{"name": "set_rate_limit", "argument": "10"}]}, "v4")
    check("behavior com argumento é recusado na v4", False, "traduziu o que não sabe traduzir")
except azion.TranslationError:
    check("behavior com argumento é recusado na v4", True)
try:
    azion.rule_to_wire(rule, "v5")
    check("versão desconhecida é recusada", False, "aceitou v5")
except ValueError:
    check("versão desconhecida é recusada", True)

print("\ntradução do firewall")
FW_V4 = {"id": 3, "name": "prod-gamma", "active": True, "modules": {
    "ddos_protection": {"enabled": True}, "waf": {"enabled": False},
    "functions": {"enabled": False}, "network_protection": {"enabled": False}}}
n4 = azion.firewall_from_wire(FW_V4, "v4")
check("modules aninhados viram flags planas", n4 == FW_NO_NET, n4)
check("v3 passa o firewall adiante sem mexer",
      azion.firewall_from_wire(FW_FULL, "v3") == FW_FULL)
FW_V4_ON = {**FW_V4, "modules": {**FW_V4["modules"], "network_protection": {"enabled": True}}}
check("o SKIP por módulo funciona igual com firewall vindo da v4",
      catalog.missing_modules(r3, azion.firewall_from_wire(FW_V4, "v4"))
      == ["network_protection_enabled"]
      and catalog.missing_modules(r3, azion.firewall_from_wire(FW_V4_ON, "v4")) == [])

print("\nbase URL por versão")
check("v4 é o padrão", azion.DEFAULT_API_VERSION == "v4")
check("v4 aponta para api.azion.com/v4",
      azion.default_base_url("v4") == "https://api.azion.com/v4")
check("v3 aponta para api.azionapi.net",
      azion.default_base_url("v3") == "https://api.azionapi.net")

print("\nresumo")
totals = engine.summarize([{"action": "CREATE"}, {"action": "CREATE"}, {"action": "SKIP"}])
check("summarize conta por ação", totals == {"CREATE": 2, "SKIP": 1}, totals)

print()
if FAILS:
    print(f"{len(FAILS)} FALHA(S): " + "; ".join(FAILS))
    sys.exit(1)
print("todos os testes do motor passaram")
