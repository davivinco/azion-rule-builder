#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
engine.py — monta a regra, simula (plan) e aplica na frota.

Regras do jogo:
  - `plan` NUNCA escreve. É seguro rodar a qualquer momento.
  - idempotência é por NOME da regra: aplicar duas vezes não duplica.
  - se o firewall alvo não tem um módulo exigido pela regra, a regra é PULADA com aviso,
    nunca aplicada pela metade.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import catalog
from azion import ApiError, AzionClient

# Campos que definem o estado desejado de uma regra. O resto (id, timestamps, ordem
# atribuída pelo servidor) é ruído para efeito de comparação.
COMPARED_FIELDS = ("name", "description", "is_active", "criteria", "behaviors")


class ValidationError(Exception):
    """Regra malformada — erro do usuário, não da API."""


# --------------------------------------------------------------------------------------
# Construção
# --------------------------------------------------------------------------------------


def build_rule(spec: Dict[str, Any]) -> Dict[str, Any]:
    """Converte o que veio da interface no corpo que a API espera.

    spec = {
      "name": str,
      "description": str,
      "is_active": bool,
      "conditions": [{"variable": ..., "operator": ..., "value": ...}, ...],
      "behavior": "deny" | "drop",
    }
    """
    name = str(spec.get("name") or "").strip()
    if not name:
        raise ValidationError("a regra precisa de um nome")

    behavior_id = str(spec.get("behavior") or "").strip()
    if behavior_id not in catalog.BEHAVIORS_BY_ID:
        raise ValidationError(f"behavior desconhecido: {behavior_id!r}")

    raw_conditions = spec.get("conditions") or []
    if not raw_conditions:
        raise ValidationError("a regra precisa de pelo menos uma condição")

    conditions: List[Dict[str, Any]] = []
    for idx, cond in enumerate(raw_conditions):
        variable = str(cond.get("variable") or "")
        operator = str(cond.get("operator") or "")
        if variable not in catalog.VARIABLES_BY_ID:
            raise ValidationError(f"variável desconhecida: {variable!r}")
        op_spec = catalog.OPERATORS_BY_ID.get(operator)
        if not op_spec:
            raise ValidationError(f"operador desconhecido: {operator!r}")

        if idx == 0:
            conditional = "if"
        else:
            conditional = str(cond.get("conditional") or "and")
            if conditional not in catalog.CONDITIONALS_BY_ID:
                raise ValidationError(f"conditional desconhecido: {conditional!r}")

        item: Dict[str, Any] = {
            # a primeira condição abre com "if"; as demais encadeiam com "and"/"or"
            "conditional": conditional,
            "variable": variable,
            "operator": operator,
        }
        if op_spec["needs_value"]:
            raw = cond.get("value")
            text = "" if raw is None else str(raw)
            label = catalog.VARIABLES_BY_ID[variable]["label"]
            if not text.strip():
                raise ValidationError(
                    f"a condição {idx + 1} ({label} {op_spec['label']}) precisa de um valor"
                )
            if op_spec.get("value_type") == "int":
                # operadores de lista recebem o ID numérico de uma Network List
                try:
                    value: Any = int(text.strip())
                except ValueError:
                    raise ValidationError(
                        f"a condição {idx + 1} ({label} {op_spec['label']}) precisa de um "
                        f"ID numérico de Network List, não {text!r}"
                    ) from None
            else:
                value = text
            # o campo chama `argument`. Já foi `input_value` aqui e a API aceitava o POST
            # gravando a condição sem valor, em silêncio. Não renomear sem reler da API.
            item["argument"] = value
        conditions.append(item)

    return {
        "name": name,
        "description": str(spec.get("description") or ""),
        "is_active": bool(spec.get("is_active", True)),
        # criteria é lista de listas: a externa é OR, a interna é AND.
        # A interface monta um único grupo (todas as condições em AND).
        "criteria": [conditions],
        # deny e drop não levam argumento: a API grava só {"name": ...}. Behaviors que
        # levam (set_rate_limit, set_waf_ruleset_and_waf_mode) usariam "argument" aqui.
        "behaviors": [{"name": behavior_id}],
    }


_CONNECTOR_WORD = {"and": "e", "or": "ou"}


def describe_rule(rule: Dict[str, Any]) -> str:
    """Descrição legível, para confirmação e para o registro de auditoria."""
    text = ""
    for group in rule.get("criteria") or []:
        for cond in group:
            var = catalog.VARIABLES_BY_ID.get(cond.get("variable"), {})
            op = catalog.OPERATORS_BY_ID.get(cond.get("operator"), {})
            piece = f"{var.get('label', cond.get('variable'))} {op.get('label', cond.get('operator'))}"
            if "argument" in cond:
                piece += f" \"{cond['argument']}\""
            if text:
                connector = _CONNECTOR_WORD.get(cond.get("conditional"), "e")
                text += f" {connector} {piece}"
            else:
                text = piece
    behaviors = ", ".join(
        catalog.BEHAVIORS_BY_ID.get(b.get("name"), {}).get("label", str(b.get("name")))
        for b in rule.get("behaviors") or []
    )
    return f"Se {text}, então {behaviors}"


# --------------------------------------------------------------------------------------
# Comparação
# --------------------------------------------------------------------------------------


def _clean(value: Any) -> Any:
    """Normaliza para comparação: remove chaves nulas e ordena o que não tem ordem."""
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in sorted(value.items()) if v is not None}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def normalize(rule: Dict[str, Any]) -> Dict[str, Any]:
    out = {}
    for field in COMPARED_FIELDS:
        if field in rule and rule[field] is not None:
            out[field] = _clean(rule[field])
    out.setdefault("description", "")
    out.setdefault("is_active", True)
    return out


def diff(current: Dict[str, Any], desired: Dict[str, Any]) -> Dict[str, Any]:
    """Diferença campo a campo entre o que está lá e o que queremos."""
    a, b = normalize(current), normalize(desired)
    out: Dict[str, Any] = {}
    for field in COMPARED_FIELDS:
        if a.get(field) != b.get(field):
            out[field] = {"atual": a.get(field), "desejado": b.get(field)}
    return out


# --------------------------------------------------------------------------------------
# Plan
# --------------------------------------------------------------------------------------


def plan_for_firewall(
    client: AzionClient,
    firewall: Dict[str, Any],
    rule: Dict[str, Any],
    remove: bool = False,
    update_only: bool = False,
) -> Dict[str, Any]:
    """O que aconteceria neste firewall. Somente leitura."""
    result: Dict[str, Any] = {
        "firewall_id": firewall.get("id"),
        "firewall_name": firewall.get("name"),
        "is_active": bool(firewall.get("is_active")),
        "action": None,
        "reason": "",
        "diff": {},
        "existing_rule_id": None,
        "error": None,
    }

    try:
        existing = client.list_rules(firewall.get("id"))
    except ApiError as exc:
        result["action"] = "ERROR"
        result["error"] = str(exc)
        return result

    match = next((r for r in existing if str(r.get("name")) == str(rule["name"])), None)
    if match:
        result["existing_rule_id"] = match.get("id")

    if remove:
        if match:
            result["action"] = "DELETE"
            result["reason"] = "regra existe no alvo e será removida"
        else:
            result["action"] = "NOOP"
            result["reason"] = "regra não existe neste firewall"
        return result

    missing = catalog.missing_modules(rule, firewall)
    if missing:
        labels = ", ".join(catalog.MODULE_LABELS.get(m, m) for m in missing)
        result["action"] = "SKIP"
        result["reason"] = f"módulo desabilitado no alvo: {labels}"
        return result

    if not match:
        if update_only:
            result["action"] = "SKIP"
            result["reason"] = "regra não existe neste firewall — modo alteração não cria regras novas"
            return result
        result["action"] = "CREATE"
        result["reason"] = "regra ainda não existe neste firewall"
        return result

    field_diff = diff(match, rule)
    if field_diff:
        result["action"] = "UPDATE"
        result["reason"] = "regra existe com conteúdo diferente"
        result["diff"] = field_diff
    else:
        result["action"] = "NOOP"
        result["reason"] = "regra já está como desejado"
    return result


# --------------------------------------------------------------------------------------
# Apply
# --------------------------------------------------------------------------------------


def apply_plan(
    client: AzionClient,
    plan: Dict[str, Any],
    rule: Dict[str, Any],
) -> Dict[str, Any]:
    """Executa uma decisão do plan. Só escreve em CREATE, UPDATE e DELETE."""
    out = {
        "firewall_id": plan["firewall_id"],
        "firewall_name": plan["firewall_name"],
        "action": plan["action"],
        "status": "skipped",
        "error": None,
    }
    try:
        if plan["action"] == "CREATE":
            client.create_rule(plan["firewall_id"], rule)
            out["status"] = "ok"
        elif plan["action"] == "UPDATE":
            client.update_rule(plan["firewall_id"], plan["existing_rule_id"], rule)
            out["status"] = "ok"
        elif plan["action"] == "DELETE":
            client.delete_rule(plan["firewall_id"], plan["existing_rule_id"])
            out["status"] = "ok"
        else:
            # SKIP, NOOP e ERROR não escrevem nada
            out["status"] = "skipped"
    except ApiError as exc:
        out["status"] = "error"
        out["error"] = str(exc)
    return out


def verify_applied(
    client: AzionClient,
    plan: Dict[str, Any],
    rule: Dict[str, Any],
    removed: bool = False,
) -> Dict[str, Any]:
    """Relê a regra no firewall e confere se ficou como pedimos.

    Existe porque a API pode aceitar um POST com 201 e mesmo assim ignorar campos que
    não reconhece — o resultado é uma regra gravada pela metade, sem nenhum erro.
    Escrever e torcer não é suficiente: é preciso reler.
    """
    out = {
        "firewall_id": plan["firewall_id"],
        "firewall_name": plan["firewall_name"],
        "ok": False,
        "problem": None,
        "diff": {},
    }
    try:
        existing = client.list_rules(plan["firewall_id"])
    except ApiError as exc:
        out["problem"] = f"não foi possível reler: {exc}"
        return out

    match = next((r for r in existing if str(r.get("name")) == str(rule["name"])), None)

    if removed:
        if match:
            out["problem"] = "a regra continua no firewall depois da remoção"
        else:
            out["ok"] = True
        return out

    if not match:
        out["problem"] = "a regra não está no firewall depois da aplicação"
        return out

    field_diff = diff(match, rule)
    if field_diff:
        out["diff"] = field_diff
        campos = ", ".join(sorted(field_diff))
        out["problem"] = f"a API gravou diferente do enviado: {campos}"
        return out

    out["ok"] = True
    return out


def summarize(plans: List[Dict[str, Any]]) -> Dict[str, int]:
    totals: Dict[str, int] = {}
    for plan in plans:
        totals[plan["action"]] = totals.get(plan["action"], 0) + 1
    return totals
