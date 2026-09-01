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
├── azion.py            # clientes HTTP v3 e v4 — toda a rede, e toda a diferença
│                       # entre as duas versões, estão aqui
├── catalog.py          # vocabulário: variáveis, operadores, behaviors
├── verify_catalog.py   # confere o catálogo contra a conta real (somente leitura)
├── mock.py             # API falsa (v3 e v4), para testar sem tocar na conta
└── test_engine.py      # testes do motor e da tradução v3/v4, sem rede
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

## As duas versões da API

O console fala com a **v4** (padrão) ou com a **v3** (deprecada). Escolha no seletor
**API** no topo da tela, ou na linha de comando:

```bash
python3 server.py --api-version v4     # padrão
python3 server.py --api-version v3
```

Trocar de versão pela tela não pede o token de novo — ele é o mesmo personal token nas
duas. A frota e as Network Lists em cache são descartadas, porque agora vêm de outra API.

O resto do programa não sabe em que versão está: `engine.py` monta e compara sempre no
mesmo formato, e cada cliente traduz na entrada e na saída. Por isso a mesma regra dá
`NOOP` nas duas versões — criar pela v4 e reler pela v3 mostra a mesma regra.

O que de fato muda no fio:

| | v3 | v4 |
|---|---|---|
| base URL | `api.azionapi.net` | `api.azion.com/v4` |
| `Accept` | `application/json; version=3` | `application/json` |
| firewalls | `/edge_firewall` | `/workspace/firewalls` |
| regras | `.../{id}/rules_engine` | `/workspace/firewalls/{id}/request_rules` |
| network lists | `/network_lists` | `/workspace/network_lists` |
| regra ativa | `is_active` | `active` |
| variável | `request_uri` | `${request_uri}` |
| behavior | `{"name": "deny"}` | `{"type": "deny"}` |
| módulos | flags `waf_enabled`, … | `modules: {waf: {enabled: true}}` |
| resposta | `{"results": …}` | `{"state": "executed", "data": …}` |

O painel **JSON que será enviado à API** mostra o corpo já traduzido para a versão
selecionada — é literalmente o que sai do processo.

## O fluxo

1. **A regra** — nome, condições e behavior. O painel da direita mostra, em tempo real,
   o JSON exato que será enviado à API.
2. **Onde aplicar** — filtre a frota, use *só ativos* e os atalhos *Limpar* e *Todos*
   (seleciona tudo que estiver visível no filtro). Os badges `WAF` `FUNC` `NET` mostram
   os módulos de cada firewall.
3. **Conferir e executar** — *Simular (plan)* nunca escreve. *Aplicar* pede confirmação
   digitada. *Modo remoção* apaga dos alvos a regra com aquele nome. *Modo alteração*
   atualiza, nos alvos que já têm uma regra com esse nome, os valores para o que estiver
   no formulário agora — e nunca cria regra nova em quem não tem. Os dois modos são
   mutuamente exclusivos.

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

## A estrutura da regra

Na **v3** (conferida contra conta real):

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

Na **v4** (conferida contra o OpenAPI oficial, `aziontech/azionapi-openapi`):

```json
{
  "name": "[GLOBAL] Block test.php",
  "active": true,
  "criteria": [[
    {"conditional": "if", "variable": "${request_uri}",
     "operator": "is_equal", "argument": "/test.php"}
  ]],
  "behaviors": [{"type": "deny"}]
}
```

Detalhes que custaram um incidente e por isso estão travados por teste:

- o valor de comparação chama **`argument`**, não `input_value`. Com o nome errado, a API
  responde **201 e grava a condição sem o valor** — sem erro nenhum. Vale nas duas versões;
- na v3 a variável vai **crua** (`request_uri`); na v4 vai **envolvida em `${ }`**;
- `deny` e `drop` vão **sem argumento**, e a chave do nome muda: `name` na v3, `type` na v4;
- na v4 o schema é `additionalProperties: false` — mandar `is_active` junto de `active`
  faz a requisição inteira ser recusada.

Sobre o `${ }`: o enum do OpenAPI publicado escreve `$(request_uri)`, com **parênteses**.
Está errado — a API aceita `${request_uri}`, com **chaves**, que é o que a documentação
em prosa e o painel mostram. Conferido contra conta real. Onde o spec e a conta
discordam, vale a conta.

O envelope é definido num lugar só, `azion.v4_variable`. Na leitura, as três formas
(crua, `${}`, `$()`) são aceitas e normalizadas, para que uma diferença de escrita não
vire uma divergência falsa na conferência.

Operadores de lista (`is_in_list`, `is_not_in_list`) recebem o **ID numérico** de uma
Network List, não texto.

## Conferir o catálogo contra a sua conta

`catalog.py` é a única fonte de verdade sobre quais variáveis, operadores e behaviors a
interface oferece. Para conferir contra a realidade da sua conta, sem escrever nada:

```bash
AZION_TOKEN='seu_token' python3 verify_catalog.py                        # v4
AZION_TOKEN='seu_token' AZION_API_VERSION=v3 python3 verify_catalog.py   # v3
```

Ele lê as regras que já existem, compara com o catálogo e aponta qualquer identificador
em uso que esteja faltando. Se aparecer algo como `AUSENTE`, acrescente em `catalog.py` —
nenhum outro arquivo precisa mudar.

## Testar sem tocar na conta

```bash
python3 mock.py &                                              # porta 8099
python3 server.py --base-url http://127.0.0.1:8099 --open
```

O mock atende as **duas versões no mesmo endereço**, cada uma na sua família de caminhos,
então dá para trocar de versão pela tela sem reiniciar nada. Ele guarda o estado num
formato só: criar uma regra pela v4 e reler pela v3 mostra a mesma regra.

A frota falsa cobre os casos interessantes: regra idêntica (`NOOP`), regra divergente
(`UPDATE` com diff), firewall sem módulo (`SKIP`), firewall vazio (`CREATE`) e um que
devolve 429 na primeira leitura, para exercitar o retry. O token `ruim` é rejeitado com
401, para testar a recusa.

O mock é **estrito de propósito**: recusa `is_active` num corpo v4, variável crua na v4,
variável com envelope na v3, `input_value` no lugar de `argument` e qualquer campo que o
schema daquela versão não declare. A API real aceitaria calada e gravaria errado; aqui o
erro aparece no teste.

Testes do motor, sem rede:

```bash
python3 test_engine.py
```

## Notas

- A **API v3 está deprecada** — por isso a v4 é o padrão. A v3 continua disponível para
  contas que ainda não migraram.
- O catálogo oferece o **vocabulário comum às duas versões**. A v4 tem duas variáveis a
  mais (`ssl_verification_status`, `client_certificate_validation`) que ainda não estão
  em `catalog.py`.
- Behaviors com argumento (`set_rate_limit`, `set_waf`, `run_function`) não têm tradução
  para a v4 e o catálogo não os oferece. Se um dia oferecer, `azion.rule_to_wire` recusa
  com erro explícito em vez de mandar um corpo mal traduzido.
- Na v4, uma **rota inexistente responde 204 sem corpo**, não 404. Um caminho errado não
  estoura: devolve "nenhum resultado". O mock reproduz isso de propósito.
- As condições ficam num único grupo; entre cada par você escolhe **E** ou **OU**
  (`conditional`: `and`/`or`), como no Rules Engine da Azion — `and` tem precedência
  implícita sobre `or`. Grupos explícitos de precedência (`criteria` como lista de
  listas) a API suporta, mas a interface ainda não expõe isso.

## Opções

```bash
python3 server.py --port 8801 --api-version v4 --concurrency 4 -v
```

`--base-url` sobrescreve o endereço da versão escolhida (o mock, por exemplo). Quando
informada, ela fica fixa: trocar de versão na tela muda o formato das chamadas, não o
endereço.
