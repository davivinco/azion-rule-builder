#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify_catalog.py — confere o catálogo contra uma conta real. SOMENTE LEITURA.

    AZION_TOKEN='...' python3 verify_catalog.py
    AZION_TOKEN='...' AZION_API_VERSION=v3 python3 verify_catalog.py   # padrão: v4

Lê as regras que já existem nos seus firewalls e compara os identificadores encontrados
com os que estão em catalog.py. Serve para responder à pergunta que a documentação
pública não responde: os nomes de API estão certos?

Não cria, não altera e não remove nada.
"""

from __future__ import annotations

import os
import sys
from collections import Counter
from typing import Any, Dict

import azion
import catalog


def main() -> int:
    token = os.environ.get("AZION_TOKEN")
    if not token:
        print("erro: defina AZION_TOKEN.\n  AZION_TOKEN='...' python3 verify_catalog.py",
              file=sys.stderr)
        return 1

    try:
        version = azion.normalize_api_version(os.environ.get("AZION_API_VERSION"))
    except ValueError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    base_url = os.environ.get("AZION_BASE_URL") or azion.default_base_url(version)
    client = azion.make_client(token=token, api_version=version, base_url=base_url)

    # o cliente devolve tudo em formato neutro, então a conferência abaixo vale igual nas
    # duas versões: a variável já chega crua e o behavior já chega em `name`
    print(f"lendo {base_url} na API {version} (somente leitura)…\n")
    try:
        firewalls = client.list_firewalls()
    except azion.ApiError as exc:
        print(f"falha ao listar firewalls: {exc}", file=sys.stderr)
        return 2

    variables: Counter = Counter()
    operators: Counter = Counter()
    behaviors: Counter = Counter()
    total_rules = 0
    errors = 0

    for fw in firewalls:
        try:
            rules = client.list_rules(fw.get("id"))
        except azion.ApiError as exc:
            print(f"  #{fw.get('id')} {fw.get('name')}: ERRO {exc}")
            errors += 1
            continue
        total_rules += len(rules)
        print(f"  #{fw.get('id')} {fw.get('name')}: {len(rules)} regra(s)")
        for rule in rules:
            for group in rule.get("criteria") or []:
                for cond in group or []:
                    var = str(cond.get("variable") or "").strip("${} ")
                    if var:
                        variables[var] += 1
                    if cond.get("operator"):
                        operators[str(cond["operator"])] += 1
            for beh in rule.get("behaviors") or []:
                if isinstance(beh, dict) and beh.get("name"):
                    behaviors[str(beh["name"])] += 1

    print(f"\n{len(firewalls)} firewall(s), {total_rules} regra(s)"
          + (f", {errors} inacessível(is)" if errors else ""))

    def report(title: str, found: Counter, known: Dict[str, Any]) -> None:
        print(f"\n{title}")
        if not found:
            print("  (nenhum encontrado nas regras existentes)")
        for name, count in found.most_common():
            mark = "ok      " if name in known else "AUSENTE "
            print(f"  {mark}{name}  ({count}x)")
        nao_vistos = [k for k in known if k not in found]
        if nao_vistos:
            print(f"  não vistos na conta (não significa errado): {', '.join(sorted(nao_vistos))}")

    report("VARIÁVEIS", variables, catalog.VARIABLES_BY_ID)
    report("OPERADORES", operators, catalog.OPERATORS_BY_ID)
    report("BEHAVIORS", behaviors, catalog.BEHAVIORS_BY_ID)

    faltando = ([v for v in variables if v not in catalog.VARIABLES_BY_ID]
                + [o for o in operators if o not in catalog.OPERATORS_BY_ID])
    if faltando:
        print(f"\n⚠️  identificadores em uso na conta que NÃO estão em catalog.py: "
              f"{', '.join(sorted(set(faltando)))}")
        print("   Acrescente-os em catalog.py para que apareçam na interface.")
    else:
        print("\nnenhum identificador desconhecido — o catálogo cobre o que a conta usa.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
