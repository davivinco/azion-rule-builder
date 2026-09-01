#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dump_rules.py — imprime o JSON CRU das regras de um firewall. SOMENTE LEITURA.

    AZION_TOKEN='...' python3 dump_rules.py            # lista os firewalls
    AZION_TOKEN='...' python3 dump_rules.py 1234       # despeja as regras do firewall 1234

Serve para descobrir a estrutura exata que a API usa — em especial o nome do campo que
guarda o valor de comparação numa condição de criteria.

Crie uma regra pelo painel da Azion, com o valor preenchido, e rode isto apontando para
aquele firewall. O JSON que sair é a verdade; o resto é suposição.
"""

from __future__ import annotations

import json
import os
import sys

import azion


def main() -> int:
    token = os.environ.get("AZION_TOKEN")
    if not token:
        print("erro: defina AZION_TOKEN.", file=sys.stderr)
        return 1

    try:
        version = azion.normalize_api_version(os.environ.get("AZION_API_VERSION"))
    except ValueError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    client = azion.make_client(
        token=token, api_version=version,
        base_url=os.environ.get("AZION_BASE_URL") or azion.default_base_url(version),
    )

    if len(sys.argv) < 2:
        try:
            firewalls = client.list_firewalls()
        except azion.ApiError as exc:
            print(f"falha: {exc}", file=sys.stderr)
            return 2
        print("firewalls da conta:\n")
        for fw in firewalls:
            print(f"  {fw.get('id'):<12} {fw.get('name')}")
        print("\nrode de novo passando um id para ver as regras:")
        print("  AZION_TOKEN='...' python3 dump_rules.py <id>")
        return 0

    fw_id = sys.argv[1]
    try:
        # CRU de propósito: sem passar pela tradução para o formato neutro. O objetivo
        # aqui é ver o que a API devolve, não o que o cliente entendeu dela.
        rules = client.list_rules_raw(fw_id)
    except azion.ApiError as exc:
        print(f"falha ao ler as regras: {exc}", file=sys.stderr)
        return 2

    print(f"# {len(rules)} regra(s) no firewall {fw_id}, como a API {version} devolveu\n")
    print(json.dumps(rules, indent=2, ensure_ascii=False))

    # destaca as chaves usadas dentro de cada condição — é onde está a resposta
    chaves = set()
    for rule in rules:
        for group in rule.get("criteria") or []:
            for cond in group or []:
                if isinstance(cond, dict):
                    chaves.update(cond.keys())
    if chaves:
        print("\n" + "=" * 60)
        print("CHAVES encontradas dentro das condições de criteria:")
        for k in sorted(chaves):
            print(f"  {k}")
        print("\nO campo que guarda o valor de comparação é um destes.")
        print("Se NÃO houver 'input_value' na lista, é esse o bug.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
