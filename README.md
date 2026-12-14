# PrivPath

[![CI](https://github.com/brunopng09/privpath/actions/workflows/ci.yml/badge.svg)](https://github.com/brunopng09/privpath/actions/workflows/ci.yml)

> **Status: projeto em andamento.** O motor determinístico, a CLI, a UI web e a
> camada LLM estão funcionais e testados; a rodada atual de trabalho é fechar
> CI com lint/typecheck/coverage, validação externa do corpus de avaliação e
> os itens de acabamento listados nas limitações. Issues e sugestões são
> bem-vindas.

PrivPath encontra caminhos de escalada de privilégio em Kubernetes RBAC. Recebe
dumps YAML de roles, bindings e workloads coletados com `kubectl`, calcula as
permissões efetivas e mostra quais sujeitos alcançam cada crown jewel, com a
evidência de cada salto.

```powershell
.\.venv\Scripts\python.exe -m privpath analyze fixtures\lab -s sa:api-sa -n backend
```

O exemplo analisa o sujeito `sa:api-sa` no namespace `backend`; a saída mostra
os caminhos encontrados e suas evidências. Consulte [Uso](#uso) para os demais
comandos.

---

## Instalação

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Uso

```powershell
# resumo do dump
python -m privpath summary fixtures\lab

# quem existe neste dump
python -m privpath subjects fixtures\lab

# permissões efetivas de um sujeito (com evidência)
python -m privpath who-can fixtures\lab sa:api-sa -n backend

# testa uma ação específica (exit code 0 = permitido, 1 = negado)
python -m privpath can fixtures\lab sa:api-sa create pods/exec -n backend

# procura caminhos de escalada até os crown jewels
python -m privpath analyze fixtures\lab
python -m privpath analyze fixtures\lab -s sa:ci-runner -n backend
python -m privpath analyze fixtures\lab --max-depth 3 --fail-on-find

# rotas alternativas para a mesma crown e saída JSON (schema_version 1)
python -m privpath analyze fixtures\lab --all-paths --json

# interface web: grafo interativo e lista de caminhos (http://127.0.0.1:8000)
python -m privpath serve fixtures\lab

# avalia o motor contra o corpus rotulado (gate de regressão)
python -m privpath eval fixtures\corpus

# explica o caminho com LLM (requer configuração de LLM, seção abaixo)
python -m privpath explain fixtures\lab -s sa:ci-runner -n backend

# propõe correção e verifica o resultado reexecutando o motor
python -m privpath remediate fixtures\lab -s sa:ci-runner -n backend -o corrigido.yaml

# OPCIONAL: segunda verificação semântica com o juiz Jev (requer TYPESAFE_API_KEY)
python -m privpath judge fixtures\lab -s sa:ci-runner -n backend
```

> **UI sem autenticação.** `serve` não autentica usuários e expõe o dump de
> RBAC — material sensível (sujeitos, bindings, roles e workloads). O default
> é `127.0.0.1:8000`; mantenha o acesso local ou em rede confiável. Bind em
> `0.0.0.0` não adiciona autenticação.

Saída do `analyze`:

```
serviceaccount/api-sa (ns backend)  ->  leitura de secrets em kube-system  (secrets:kube-system, 2 salto(s))
  1. [P2] executa em pod em backend
     ganho : Deployment/payments-api (ns backend) roda com serviceaccount/payments-admin (ns backend)
     evid. : RoleBinding/dev-debug-binding (ns backend) -> Role/dev-debug (ns backend)
  2. [P1] lê secrets em kube-system (get)
     ganho : lê objetos Secret em kube-system; o conteúdo não está no dump analisado
     evid. : ClusterRoleBinding/payments-admin-binding -> ClusterRole/payments-admin
     crown : leitura de Secrets em kube-system; o impacto depende dos objetos presentes
```

Passos condicionais exibem uma linha `cond. : ...`; a condição não é um fato
garantido pelo motor. `analyze --json` (versão 1) traz `complete` e
`truncation_reasons` (globais e por sujeito) e os `limits` usados na busca; com
`--fail-on-find`, sai 2 quando não há caminho mas a busca foi truncada
(inconclusiva). `--all-paths` enumera rotas alternativas para a mesma crown; o
default continua sendo um caminho por crown. `who-can --json` e `can --json`
também retornam grants e regras em JSON versão 1.

Gerar o dump a partir de um cluster próprio:

```powershell
kubectl get clusterroles,roles,clusterrolebindings,rolebindings -A -o yaml > rbac.yaml
kubectl get pods,deployments,statefulsets,daemonsets,cronjobs -A -o yaml > workloads.yaml
```

## Configuração do LLM

O subcomando `explain` usa um endpoint compatível com a API OpenAI. A
configuração vem do ambiente:

| variável | obrigatória | descrição |
|---|---|---|
| `PRIVPATH_LLM_BASE_URL` | não | raiz da API; default `https://api.openai.com/v1` |
| `PRIVPATH_LLM_API_KEY` | sim | chave enviada como `Authorization: Bearer ...` |
| `PRIVPATH_LLM_MODEL` | sim | nome do modelo enviado no campo `model` |

Exemplo de `.env` com **DeepSeek** (compatível com a API OpenAI — é só apontar
a base URL; copie `.env.example`):

```dotenv
PRIVPATH_LLM_BASE_URL=https://api.deepseek.com/v1
PRIVPATH_LLM_API_KEY=sk-...
PRIVPATH_LLM_MODEL=deepseek-chat
```

PowerShell:

```powershell
$env:PRIVPATH_LLM_BASE_URL = "https://api.deepseek.com/v1"
$env:PRIVPATH_LLM_API_KEY  = "sk-..."
$env:PRIVPATH_LLM_MODEL    = "deepseek-chat"
.\.venv\Scripts\python.exe -m privpath explain fixtures\lab -s sa:ci-runner -n backend
```

Smoke completo do pipeline de IA com API real (explain → remediate → prova
por reexecução), lendo o `.env`:

```powershell
.\scripts\smoke-llm.ps1
```

Sem `PRIVPATH_LLM_API_KEY` ou `PRIVPATH_LLM_MODEL`, o comando sai com código 2
e uma mensagem de configuração clara, sem tentar acesso à rede.

<a id="fronteira-de-decisao"></a>
## Fronteira de decisão

O motor determinístico calcula os caminhos. O LLM escreve a explicação e propõe
um YAML de remediação; o LLM nunca decide o resultado. O Jev, quando habilitado,
avalia frases e apenas sinaliza casos para revisão, sem alterar caminhos ou
remediações. O código divide a explicação em frases e exige que cada uma cite
um passo existente no formato
`[passo N]`. Frases sem âncora válida são descartadas e entram no denominador
de `groundedness` (frases válidas / total). Essa métrica mede disciplina de
citação, não veracidade semântica. Passos com `conditional_reason` entram no
prompt como hipótese: o texto não pode tratar o efeito condicional como fato
garantido. Se a busca foi truncada, `explain` e `judge` avisam e não concluem
que não existem outros caminhos.

## Remediação

```powershell
.\.venv\Scripts\python.exe -m privpath remediate fixtures\lab -s sa:ci-runner -n backend -o remediated.yaml
```

O comando usa o sujeito informado, escolhe o **menor caminho** de escalada e
mira o crown jewel desse caminho: **todos** os caminhos para aquele crown
precisam sumir, não apenas o menor.

Loop (no máximo 3 iterações, ajustável com `--max-iterations`):

1. Propõe — o LLM recebe o dump YAML inteiro mais os caminhos (passos e
   evidências) e devolve o dump inteiro corrigido em um bloco ` ```yaml `.
2. Valida o contrato antes de reexecutar — o YAML precisa parsear; o multiset
   de `(kind, namespace, name)` tem que ser idêntico ao original; o
   sujeito-alvo continua como `subject` de algum binding; e **somente** a
   lista `rules` de Role/ClusterRole pode mudar. Metadata, labels, subjects,
   roleRef, workloads e o envelope de `kind: List` precisam permanecer iguais.
3. Reexecuta — o YAML proposto é gravado em arquivo temporário, carregado
   pelo mesmo `parser.load` e analisado pelo mesmo motor, para o mesmo
   sujeito, com busca **completa** e comparação de caminhos/crowns antes e
   depois.
4. Prova — só há convergência quando a busca reexecutada termina completa,
   devolve 0 caminhos para o crown alvo, não cria crown nova e não amplia
   rotas para crowns não-alvo. Aí o `--out` é gravado e o relatório imprime
   `análise reexecutada: 0 caminhos para <crown>`. Se ainda houver caminho, a
   proposta validada vira o novo ponto de partida da próxima iteração.

Proteções:

- o dump original **nunca** é sobrescrito; se o `--out` já existir, o comando
  recusa com mensagem clara (não existe `--force`);
- `-last` também é criado de forma exclusiva: um `-last` preexistente não é
  sobrescrito, e uma resposta inválida ou não analisável **não** vira último
  estado;
- o arquivo final é sempre o YAML que passou no contrato **e** na prova por
  reexecução — nunca um diff textual aplicado às cegas;
- dumps acima de 256 KiB (UTF-8) são recusados antes da chamada ao LLM; o
  cliente também recusa contexto `system+user` acima de 512 KiB e pede
  `max_tokens=4096`.

Exit codes: `0` convergiu e provou; `1` não convergiu, ou a análise inicial já
estava truncada (nada é gravado em `--out`); `2` falta de configuração do LLM,
erro de uso/arquivo, recusa de sobrescrita ou limite de dump/contexto.

Limitações: a busca da remediação tem limites explícitos de profundidade,
caminhos e expansões. Se algum limite truncar a análise, o comando não declara
convergência. Crowns diferentes do escolhido podem permanecer se já existiam;
uma crown nova ou rota nova para crown não-alvo reprova a proposta. O resultado
é uma prova sobre o dump carregado e o sujeito analisado, não sobre o cluster
inteiro.

## Resiliência

O pipeline de IA trata a API como uma dependência externa que pode falhar.
Quando isso acontece, PrivPath degrada honestamente: a falha retorna erro, não
sucesso. O resultado que o motor determinístico já calculou permanece
disponível.

### Retry e backoff

`privpath/llm.py` repete a chamada **somente** quando a falha é transitória:

| resposta | retry? | espera antes da próxima tentativa |
|---|---|---|
| HTTP 429 (rate limit) e 5xx | sim, até 2 retries | `Retry-After` se presente e ≤ 30s; senão backoff de 1s, depois 4s, com jitter ≤ 250ms |
| demais 4xx (400, 401, 403, 404, …) | não | — |
| timeout ou falha de transporte (`httpx.HTTPError`) | não | — |

Autenticação e validação não melhoram com repetição; rede fora e timeout
indicam falha real, não instabilidade momentânea do servidor. O retry é
silencioso e não altera a saída dos comandos. `Retry-After` acima de 30s é
considerado irrazoável e substituído pelo backoff normal (o comando não fica
preso a uma espera arbitrária da API).

### Falha por comando

- **`explain`** — o caminho é encontrado pelo motor **antes** do LLM. Se a API
  falhar depois de configurada, o comando imprime o caminho completo
  (`format_path`), reporta o erro no `stderr` e sai com **3**. Nada de
  explicação parcial é impresso como se fosse completa. Se a busca já estiver
  truncada, o aviso acompanha o caminho; sem caminho e com busca incompleta, o
  comando não chama o LLM, diz que a análise é inconclusiva e sai com **1**.
- **`remediate`** — falha de API numa iteração é registrada como
  `iteração N falhou: <erro>` e **não** descarta o último YAML já validado. Se
  ainda houver orçamento de iterações, o loop tenta a próxima. Sem nenhuma
  proposta YAML utilizável, nada é gravado em `-last` (não existe "último
  estado" do LLM) e o exit é **1**; com propostas mas sem convergência, o
  `-last` contém a última proposta e o exit também é **1**. Sucesso continua
  exigindo `0 caminhos` na reexecução do motor — nunca é fabricado.
- **`judge`** (recurso opcional) — falha de transporte do LLM ou do Jev é erro
  de execução (exit 2), sem julgamento parcial. Busca truncada sem caminho não
  vira “nenhum caminho”: o comando sai com **1** sem chamar o Jev; com caminho,
  o julgamento é produzido e acompanhado do aviso de busca incompleta.

### Exit codes

| código | significado |
|---|---|
| `0` | sucesso: análise/explicação produzida, remediação convergiu e foi provada, ou busca completa sem caminho |
| `1` | resultado negativo ou inconclusivo: caminho encontrado com `--fail-on-find`, ação negada no `can`, `eval` abaixo do gate, remediação sem convergência comprovada, ou `explain`/`judge` sem caminho numa busca truncada |
| `2` | erro de uso, sujeito inválido, arquivo ou configuração (inclusive LLM ou juiz opcional não configurados); nenhuma chamada de rede é tentada por falta de configuração |
| `3` | LLM **configurado**, mas indisponível durante o `explain`; o caminho determinístico já foi impresso e a explicação não foi produzida |

## Juiz semântico (Jev) — opcional

O comando `judge` acrescenta uma verificação semântica opcional às frases
ancoradas e exige uma `TYPESAFE_API_KEY` separada. `analyze`, `explain` e
`remediate` não dependem do Jev. O pipeline, os thresholds, o harness e os
resultados do modo fake estão em [docs/jev.md](docs/jev.md).

## Estrutura

```
privpath/
  model.py       semântica de Rule (wildcards, subrecursos, resourceNames, URLs)
  parser.py      YAML -> objetos (aceita kind: List do kubectl) + workloads
  catalog.py     índice, agregação de ClusterRole, permissões efetivas
  primitives.py  os 10 primitivos de escalada + crown jewels (passos condicionais)
  engine.py      BFS de menor caminho; default um caminho por crown, --all-paths para rotas alternativas
  report.py      formatação da saída
  subjects.py    parse de sujeito compartilhado pela CLI, explain e judge
  eval.py        harness de avaliação (precision/recall/FP rate/tempo)
  webapp.py      interface web (FastAPI + Jinja2 + Cytoscape local)
  llm.py         cliente LLM compatível com OpenAI (transporte injetável)
  explain.py     explicação ancorada: [passo N] validado por código
  remediate.py   loop de remediação verificada por reexecução
  jev_judge.py   juiz semântico Jev (opcional; exige TYPESAFE_API_KEY)
  judge_eval.py  harness de agreement do juiz opcional (corpus de frases)
  cli.py         summary | subjects | who-can | can | analyze | eval | serve | explain | remediate | judge (opcional)
fixtures/
  lab/           caminhos reais (2 saltos), workloads com SA privilegiada
  safe/          sem escalada (base para medir falso positivo)
  aggregation/   ClusterRole com aggregationRule
  corpus/        24 cenários rotulados (avaliação do motor)
  eval_smoke/    3 cenários mínimos do harness
tests/             semântica, escopo, primitivos, engine, eval, web, LLM, remediação, juiz
decisoes.md        registro de decisões (contexto, escolha, alternativa, custo)
docs/              resultados do smoke e documentação do Jev
```

## Os 10 primitivos

| # | Permissão | O que ganha |
|---|---|---|
| P1 | `get`/`list` secrets | leitura de Secrets; token de ServiceAccount só é condicional à existência de um Secret de token legado (o dump não carrega Secrets) |
| P2 | `create pods/exec` | identidade da SA do workload; `node-access` só quando o workload é marcado com hostPath/hostNetwork/hostPID/hostIPC/privileged, ainda condicional ao runtime e à admissão |
| P3 | `create serviceaccounts/token` | token de uma SA conhecida no namespace (presente no dump) |
| P4 | `create pods` | identidade de uma SA conhecida no namespace; `node-access` condicional ao PodSecurity/admissão |
| P5 | `create deployments/daemonsets/statefulsets/cronjobs/jobs` | idem P4 |
| P6 | `create rolebindings` / `clusterrolebindings` | permissões de roles como **hipótese condicional**, não escolha garantida de qualquer role |
| P7 | `bind` / `escalate` em roles/clusterroles | hipótese condicional; `escalate` sem `update`/`patch` não garante gravar a role elevada |
| P8 | `update`/`patch` em roles/clusterroles | hipótese condicional; sem `escalate` não há garantia de acrescentar permissões além das atuais |
| P9 | `impersonate` | vira outra identidade |
| P10 | `get nodes/proxy` | fala direto com a kubelet |

## Decisões já tomadas

- **Escopo do binding define o escopo da permissão.** ClusterRoleBinding →
  cluster-wide. RoleBinding → apenas aquele namespace, mesmo apontando para um
  ClusterRole.
- **`apiGroups: [""]` é o grupo core.** Curinga é só `"*"`. Recursos de RBAC
  (`rolebindings`, `roles`, …) vivem em `rbac.authorization.k8s.io`;
  workloads vivem em `apps`/`batch` — consultar no grupo errado faz o
  primitivo **errar em silêncio** (dois bugs reais dessa família, corrigidos).
- **Subrecurso não é recurso.** `create pods/exec` não implica `create pods`, e
  `pods/*` cobre `pods/exec`.
- **`resourceNames` exige match exato** para verbos em que o nome do objeto é
  conhecido. `create` e `deletecollection` não são restringidos por
  `resourceNames` (o nome não chega ao authorizer), como no RBAC do Kubernetes.
- **Recursos cluster-scoped exigem grant cluster-scoped** (`nodes`,
  `clusterroles`, `namespaces`, `nodes/proxy`, …): RoleBinding não os concede,
  e regras mistas são divididas — só a parte namespaced vale num namespace.
- **Agregação:** `clusterRoleSelectors` são OR entre si; `matchLabels` e
  `matchExpressions` dentro do mesmo seletor são AND. Operadores suportados:
  `In`, `NotIn`, `Exists` e `DoesNotExist` (`NotIn` também casa quando a chave
  não existe). Resolução em ponto fixo limitado (5 passadas).
- **Referência a role ausente vira warning**, não exceção (dump parcial é comum).
- **P10 dispara pelos dois caminhos reais**: `nonResourceURLs /nodes/proxy` e
  subrecurso `nodes/proxy` (como na ClusterRole `system:node-proxy`); o
  subrecurso só vale cluster-wide.

## Limitações declaradas

- **P1 não prova token de ServiceAccount.** O dump carrega RBAC e workloads,
  não Secrets: a leitura de Secrets é provada; o token só existe se houver um
  Secret de token legado, e clusters modernos usam tokens projetados.
- **P4/P5 provam identidade, não acesso ao nó.** Criar pods/workloads permite
  rodar com a SA escolhida; `node-access` depende de o workload ser admitido
  com hostPath/hostNetwork/hostPID/hostIPC/privileged. PodSecurity Admission e
  webhooks podem bloquear na prática.
- **P2 só deriva `node-access` de workload marcado.** Sem um workload no dump
  com configuração de host/privileged, `pods/exec` fornece apenas a identidade
  da SA; o dump é parcial e pode não listar o workload relevante.
- **P6/P7/P8 são aproximações condicionais:** o motor não verifica `bind`
  por alvo nem a prevenção de privilege escalation do RBAC. A escolha de
  qualquer role (P6/P7) e o ganho por `update`/`patch` sem `escalate` (P8)
  ficam marcados com `conditional_reason`; não são permissões garantidas —
  ver `decisoes.md` (D7, D19).
- **Dump parcial subestima caminhos** (D9): o motor só conhece SAs presentes em
  bindings/workloads do dump e não carrega Secrets.
- Groundedness e veracidade: consulte a [fronteira de decisão](#fronteira-de-decisao)
  (D11).
- **Remediação só altera `rules` de Role/ClusterRole**: o contrato rejeita
  mudanças fora disso e exige busca completa na prova. Ela não valida o
  conteúdo semântico de workloads nem garante que o dump represente o cluster
  inteiro; sobre-restrição de permissões legítimas é aceita (D19).
- Associação **User → Group** não é modelada (só bindings diretos em Group).
- `resourceNames` não suporta wildcard.
- Nenhuma leitura de estado em runtime: tudo vem do YAML.

## Avaliação do motor

```
python -m privpath eval fixtures\corpus
```

O corpus tem 24 cenários sintéticos: 8 safe (0 saltos), 8 single-hop (1 salto)
e 8 multi-hop (2 saltos). O gabarito é derivado das regras P1–P10, não da saída
do motor; o `eval` é um gate de regressão contra esse corpus, não validação
independente nem medida de precisão/recall gerais em clusters reais. P7 não
ancora o gabarito: as regras não fixam se `bind`/`escalate` tem escopo
cluster-wide ou namespaced, então nenhum cenário depende exclusivamente desse
primitivo. Consulte também o [relatório do corpus](fixtures/corpus/REPORT.md).

```
cenários   : 24
precisão   : 1.000
recall     : 1.000
fp_rate    : 0.000 (0/8 cenários safe com path)
tempo médio: ~3 ms por cenário
```

`precisão` e `recall` são calculadas por crown (crowns corretos / crowns
reportados e crowns corretos / crowns esperados); o `fp_rate` usa os 8 cenários
safe como denominador. Os valores acima descrevem apenas este corpus e este
gabarito, não dados externos.

O `eval` também roda com `--json` (saída estruturada) e `--tolerant` (exit 0
mesmo com falha, para CI informativo). Sem `--tolerant`, exit 1 se qualquer
métrica cair. O CI roda a suíte pytest, o gate do corpus e o harness fake do
juiz; os steps têm labels genéricos e o número de testes não é fixado aqui.

## Resultados reais do pipeline de IA (`deepseek-chat`)

Smoke executado com a API real do DeepSeek (`temperature=0`), em
2026-11-24 — detalhes completos em `docs/resultados-smoke.md`:

| Métrica | Valor |
|---|---|
| Explain — groundedness | **1.000** (16/16 frases ancoradas, 5/5 sujeitos com caminho) |
| Remediação — convergência | **3/3 execuções, todas na 1ª iteração** |
| Prova por reexecução | 3/3 — motor confirma 0 caminhos no YAML corrigido |
| Determinismo | variação com `--max-iterations 1` produziu YAML byte a byte idêntico (MD5 igual) |
| Correções | `create→get` em `rolebindings`; remoção de `secrets` e `pods/exec`, mantendo `serviceaccounts/token` e `pods/log` |

O smoke usou uma amostra pequena: cinco sujeitos, com caminhos de 1–2 saltos.
O prompt já fornece os rótulos `[passo N]`, o caminho e o dump. Interprete
`groundedness` conforme a [fronteira de decisão](#fronteira-de-decisao). Não
houve erro de API, timeout ou recusa durante a coleta. Os números são
históricos daquela execução; o contrato atual de remediação está na seção
[Remediação](#remediação).

## Próximo passo

Não há trabalho de v2 planejado no momento. Ideias registradas, se surgir
demanda: adaptador AWS IAM, primitivos CSR/webhook/PV-hostPath e watch em tempo
real.

## Execução

### Demo local (PowerShell)

```powershell
.\demo.ps1
```

Sobe a UI em **http://localhost:8000** servindo `fixtures\lab`. Opções:

```powershell
.\demo.ps1 -Paths fixtures\lab -Port 8080
.\demo.ps1 -Paths fixtures\lab,fixtures\safe
```

O script usa o `.venv` do próprio projeto e avisa como criá-lo se faltar. Se a
execução de scripts estiver bloqueada pela política do PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\demo.ps1
```

### Servidor manual

```powershell
.\.venv\Scripts\python.exe -m privpath serve fixtures\lab
```

Default: `127.0.0.1:8000` (loopback). Para outra porta local:

```powershell
.\.venv\Scripts\python.exe -m privpath serve fixtures\lab --port 8080
```

A UI não tem autenticação. Não a exponha em interfaces públicas: bind fora do
loopback não adiciona autenticação e entrega o dump de RBAC a quem alcançar a
porta. Acesso remoto, se necessário, exige controle externo (rede confiável e
proxy/túnel com autenticação); o PrivPath não fornece essa proteção.

### Docker

```powershell
docker compose up --build
```

Depois abra **http://localhost:8000**. O Compose publica a porta apenas em
`127.0.0.1` do host; a imagem roda como usuário não-root e serve `fixtures/lab`;
`Ctrl+C` encerra.

Dentro do container, a imagem escuta em `0.0.0.0:8000`, necessário para o
mapeamento de porta do Docker. Esse bind não adiciona autenticação: a UI não
autentica usuários e o dump de RBAC é material sensível. Não publique a porta
fora do loopback.

> A UI não carrega nada de CDN em runtime: o Cytoscape (e demais assets) é
> servido localmente pela própria aplicação. A demo funciona offline.

Para subir sem Compose:

```powershell
docker build -t privpath-demo .
docker run --rm -p 127.0.0.1:8000:8000 privpath-demo
```

O `-p 127.0.0.1:8000:8000` mantém a mesma restrição ao loopback do host.
