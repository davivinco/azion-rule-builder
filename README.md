# Azion Rule Builder

Cria **uma** regra de Edge Firewall pela tela e aplica em **todos os firewalls da conta**.

A interface segue o formato do criador de regras da Azion: um bloco *Criteria* (variável,
operador, valor) e um bloco *Behavior* (Deny ou Drop). Você monta a regra uma vez, escolhe
os alvos, simula, e aplica na frota.

Só Python 3.8+ da stdlib — sem dependências externas.

```
azion-rule-builder/
├── server.py           # servidor web local (127.0.0.1)
├── ui/index.html       # interface (HTML/CSS/JS puro, sem CDN)
├── engine.py           # monta a regra, simula (plan) e aplica
├── azion.py            # cliente HTTP da API v3 — toda a rede está aqui
├── catalog.py          # vocabulário: variáveis, operadores, behaviors
├── verify_catalog.py   # confere o catálogo contra a conta real (somente leitura)
├── mock.py             # API v3 falsa, para testar sem tocar na conta
└── test_engine.py      # testes do motor, sem rede
```

## Subir

```bash
python3 server.py --open
```

O terminal imprime a URL com a chave de sessão:

```
http://127.0.0.1:8801/?k=<chave>
```

Abra essa URL uma vez; a chave vira cookie. O token pode vir de `AZION_TOKEN` ou ser
digitado na tela (badge **token** no topo).

## O fluxo

1. **A regra** — nome, condições e behavior. O painel da direita mostra, em tempo real,
   o JSON exato que será enviado à API.
2. **Onde aplicar** — filtre a frota, use *só ativos* e os atalhos *canário (1)* e
   *onda (5)*. Os badges `WAF` `FUNC` `NET` mostram os módulos de cada firewall.
3. **Conferir e executar** — *Simular (plan)* nunca escreve. *Aplicar* pede confirmação
   digitada. *Modo remoção* apaga dos alvos a regra com aquele nome.

O resultado sai por firewall com `CREATE` / `UPDATE` / `NOOP` / `SKIP` / `DELETE`, com
diff campo a campo nos updates, barra de progresso e log ao vivo.

## Garantias

- **`plan` nunca escreve.** É seguro rodar a qualquer momento. Coberto por teste.
- **Idempotente por nome da regra.** Aplicar duas vezes não duplica: a segunda vez vira
  `NOOP`. Prefixar com `[GLOBAL] ` evita colidir com regra local de um firewall.
- **Módulo faltando vira `SKIP`,** com o motivo na tela — nunca aplica pela metade.
- **Conferência por releitura.** Depois de aplicar, cada regra é relida do firewall e
  comparada com o que foi enviado. Divergência vira `MISMATCH` no resumo, alerta no log e
  o job termina como `partial`. Receber `201` não prova que a API gravou o que você
  mandou — só a releitura prova.
- **`apply` exige confirmação digitada** e fica registrado em
  `~/.azion-rule-builder/history/`. Simulações não são registradas.
- **Rollback** pelo *modo remoção*.
- Falha num firewall não derruba os outros: vira `ERROR` naquela linha.
- Retry com backoff e jitter em 429/5xx.

## Segurança

- O **token nunca vai para o navegador** — venha de `AZION_TOKEN` ou digitado na tela,
  fica só na memória do processo. A interface recebe apenas os 4 últimos caracteres.
  Não é gravado em disco, não entra no histórico nem nos logs, e some ao encerrar.
- Token digitado é **validado contra a API antes de ser adotado**: um token inválido é
  recusado e não substitui um que já estava funcionando.
- O servidor escuta apenas em `127.0.0.1`. Não exponha em `0.0.0.0`.
- `Host` e `Origin` validados contra localhost (proteção anti DNS-rebinding).
- Acesso protegido por chave de sessão, que muda a cada reinício.

## O aviso sobre regex

No Rules Engine da Azion, **`matches` é expressão regular, não igualdade**. `/test.php`
sem âncora casa com `/xtest.php` e com qualquer URI que contenha aquele trecho — o `.`
é curinga. Para o caminho exato, use **is equal**, ou ancore: `^/test\.php$`.

Aplicado como `deny` na conta inteira, essa diferença separa bloquear um arquivo de
bloquear tráfego legítimo. A interface avisa quando detecta um regex sem âncora e sugere
a versão corrigida.

## A estrutura da regra (conferida contra conta real)

```json
{
  "name": "[GLOBAL] Block test.php",
  "description": "",
  "is_active": true,
  "criteria": [[
    {"conditional": "if", "variable": "request_uri",
     "operator": "is_equal", "argument": "/test.php"}
  ]],
  "behaviors": [{"name": "deny"}]
}
```

Três detalhes que custaram um incidente e por isso estão travados por teste:

- o valor de comparação chama **`argument`**, não `input_value`. Com o nome errado, a API
  responde **201 e grava a condição sem o valor** — sem erro nenhum;
- a variável vai **crua** (`request_uri`), sem envolver em `${}`;
- `deny` e `drop` vão **sem a chave `argument`**.

Operadores de lista (`is_in_list`, `is_not_in_list`) recebem o **ID numérico** de uma
Network List, não texto.

## Conferir o catálogo contra a sua conta

`catalog.py` é a única fonte de verdade sobre quais variáveis, operadores e behaviors a
interface oferece. Para conferir contra a realidade da sua conta, sem escrever nada:

```bash
AZION_TOKEN='seu_token' python3 verify_catalog.py
```

Ele lê as regras que já existem, compara com o catálogo e aponta qualquer identificador
em uso que esteja faltando. Se aparecer algo como `AUSENTE`, acrescente em `catalog.py` —
nenhum outro arquivo precisa mudar.

## Testar sem tocar na conta

```bash
python3 mock.py &                                              # porta 8099
python3 server.py --base-url http://127.0.0.1:8099 --open
```

A frota falsa cobre os casos interessantes: regra idêntica (`NOOP`), regra divergente
(`UPDATE` com diff), firewall sem módulo (`SKIP`), firewall vazio (`CREATE`) e um que
devolve 429 na primeira leitura, para exercitar o retry. O token `ruim` é rejeitado com
401, para testar a recusa.

Testes do motor, sem rede:

```bash
python3 test_engine.py
```

## Notas

- A **API v3 está deprecada**. Todo o HTTP está isolado em `azion.py`; migrar para a v4
  é reescrever só esse arquivo.
- As condições são combinadas com **E** (AND) dentro de um único grupo. A API suporta
  grupos em OU (`criteria` é lista de listas), mas a interface ainda não expõe isso.

## Opções

```bash
python3 server.py --port 8801 --concurrency 4 --base-url https://api.azionapi.net -v
```
