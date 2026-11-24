# PrivPath

[![CI](https://github.com/brunopng09/privpath/actions/workflows/ci.yml/badge.svg)](https://github.com/brunopng09/privpath/actions/workflows/ci.yml)

Analisador de **caminhos de escalada de privilégio em Kubernetes RBAC**.

Recebe um dump de RBAC (`kubectl get ... -o yaml`), monta o grafo de permissões
efetivas e responde **quem pode o quê, com evidência de onde vem cada permissão**
— e **por onde se chega ao controle do cluster**.

A parte de IA não decide nada: o **motor determinístico** encontra o caminho; o
**LLM explica** (com citação obrigatória de passo, validada por código) e
**propõe a correção** — que só é aceita depois de o próprio motor reexecutar a
análise e provar que o caminho sumiu. O **juiz semântico Jev** é um recurso
**opcional** de verificação adicional: o produto funciona integralmente sem ele.

> Estado: **4 fases concluídas** (motor, avaliação com corpus, produto com UI +
> Docker, IA verificada). 171 testes; avaliação em 24 cenários com precisão,
> recall e FP rate perfeitos; container validado de ponta a ponta.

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

# interface web: grafo interativo e lista de caminhos (http://127.0.0.1:8000)
python -m privpath serve fixtures\lab

# avalia o motor contra o corpus rotulado (gate de regressão)
python -m privpath eval fixtures\corpus

# explica o caminho com LLM (requer configuração de LLM, seção abaixo)
python -m privpath explain fixtures\lab -s sa:ci-runner -n backend

# propõe correção e PROVA que funciona, reexecutando o motor
python -m privpath remediate fixtures\lab -s sa:ci-runner -n backend -o corrigido.yaml

# OPCIONAL: segunda verificação semântica com o juiz Jev (requer TYPESAFE_API_KEY)
python -m privpath judge fixtures\lab -s sa:ci-runner -n backend
```

Saída do `analyze`:

```
serviceaccount/api-sa (ns backend)  ->  leitura de secrets em kube-system  (secrets:kube-system, 2 salto(s))
  1. [P2] executa em pod em backend
     ganho : Deployment/payments-api (ns backend) roda com serviceaccount/payments-admin (ns backend)
     evid. : RoleBinding/dev-debug-binding (ns backend) -> Role/dev-debug (ns backend)
  2. [P1] lê secrets em kube-system (get)
     ganho : credenciais do control plane
     evid. : ClusterRoleBinding/payments-admin-binding -> ClusterRole/payments-admin
     crown : tokens de ServiceAccount e credenciais de componentes do control plane
```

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

**Princípio: o LLM nunca decide.** Ele apenas redige a explicação. O código
fatia a resposta em frases e exige que cada uma cite um passo existente do
caminho no formato `[passo N]`; frases sem âncora válida são marcadas como
descartadas e entram negativamente na métrica `groundedness` (válidas / total).
O LLM não altera o resultado do motor de análise.

## Remediação verificada

```powershell
.\.venv\Scripts\python.exe -m privpath remediate fixtures\lab -s sa:ci-runner -n backend -o remediated.yaml
```

O comando usa o sujeito informado, escolhe o **menor caminho** de escalada e
mira o crown jewel desse caminho: **todos** os caminhos para aquele crown
precisam sumir, não apenas o menor.

Loop (no máximo 3 iterações, ajustável com `--max-iterations`):

1. **Propõe** — o LLM recebe o dump YAML **inteiro** mais o caminho (passos e
   evidências) e devolve o dump inteiro corrigido em um bloco ` ```yaml `. A
   instrução é remover/apertar só as permissões que causam o caminho e manter
   todos os demais objetos, namespaces e subjects.
2. **Valida antes de reexecutar** — o YAML precisa parsear; o multiset de
   `(kind, namespace, name)` tem que ser idêntico ao original (o fix remove
   permissões, **não** objetos); e o sujeito-alvo continua presente como
   `subject` de algum binding.
3. **Reexecuta** — o YAML proposto é gravado em arquivo temporário, carregado
   pelo mesmo `parser.load` e analisado pelo mesmo motor BFS, para o mesmo
   sujeito.
4. **Prova** — só há convergência quando a análise reexecutada devolve **0
   caminhos** para o crown alvo. Aí o `--out` é gravado e o relatório imprime
   `análise reexecutada: 0 caminhos para <crown>`. Se ainda houver caminho, a
   proposta vira o novo ponto de partida da próxima iteração.

Proteções:

- o dump original **nunca** é sobrescrito; se o `--out` já existir, o comando
  recusa com mensagem clara (não existe `--force`);
- o arquivo final é sempre o YAML que passou nas validações **e** na
  reexecução — nunca um diff textual aplicado às cegas;
- se as iterações acabarem sem convergir, o último estado tentado vai para
  um arquivo irmão com sufixo `-last` (ex.: `remediated-last.yaml`), o
  relatório diz isso explicitamente e o exit é 1.

Exit codes: `0` convergiu e provou; `1` não convergiu (nada é gravado em
`--out`); `2` falta de configuração do LLM (`PRIVPATH_LLM_BASE_URL`,
`PRIVPATH_LLM_API_KEY`, `PRIVPATH_LLM_MODEL`) ou recusa de sobrescrita.

Limite honesto: o loop tem 3 tentativas por padrão. O LLM pode corrigir o
caminho pedido e **criar outro** caminho para o mesmo crown; é por isso que a
reexecução do motor, e não a resposta do LLM, decide o sucesso. Crowns
diferentes do escolhido não são remediados nem verificados nesta execução.

## Resiliência

O pipeline de IA trata a API como uma dependência externa que pode falhar. A
regra é **degradar de forma honesta**: falha de API nunca vira sucesso, nunca
vira explicação inventada e nunca apaga o progresso que o motor determinístico
já provou.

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
  explicação parcial é impresso como se fosse completa.
- **`remediate`** — falha de API numa iteração é registrada como
  `iteração N falhou: <erro>` e **não** descarta o último YAML já validado. Se
  ainda houver orçamento de iterações, o loop tenta a próxima. Sem nenhuma
  proposta YAML utilizável, nada é gravado em `-last` (não existe "último
  estado" do LLM) e o exit é **1**; com propostas mas sem convergência, o
  `-last` contém a última proposta e o exit também é **1**. Sucesso continua
  exigindo `0 caminhos` na reexecução do motor — nunca é fabricado.
- **`judge`** (recurso opcional) — mantém o comportamento existente: falha de
  transporte do LLM ou do Jev é erro de execução (exit 2), sem julgamento
  parcial.

### Exit codes

| código | significado |
|---|---|
| `0` | sucesso: análise/explicação produzida, remediação convergiu e foi provada, ou nenhum caminho encontrado |
| `1` | resultado negativo honesto: caminho encontrado com `--fail-on-find`, ação negada no `can`, `eval` abaixo do gate, ou remediação sem convergência comprovada |
| `2` | erro de uso, arquivo ou configuração (inclusive LLM ou juiz opcional não configurados); nenhuma chamada de rede é tentada por falta de configuração |
| `3` | LLM **configurado**, mas indisponível durante o `explain`; o caminho determinístico já foi impresso e a explicação não foi produzida |

**Princípio:** falha de API degrada honestamente. O motor determinístico
continua sendo a fonte da verdade; a ausência do LLM reduz a saída, não a
inventa.

## Juiz semântico (Jev) — opcional

O subcomando `judge` é um **recurso opcional** que acrescenta uma segunda
conferência à explicação: além da âncora `[passo N]` validada por código, cada
frase pode passar pelo **Jev**, o modelo de decisão da TypeSafe AI. O projeto
funciona integralmente sem ele — `analyze`, `explain` e `remediate` não
dependem do juiz; quem quiser uma camada extra de veracidade semântica liga o
recurso por conta própria. O Jev **não é um LLM**: não redige texto e não
escolhe caminhos; responde perguntas sim/não com uma probabilidade calibrada
(`noul`, de 0 a 1, = probabilidade de "sim").

O juiz exige uma `TYPESAFE_API_KEY` **separada** (console.typesafe.ai). Nota
honesta: a TypeSafe suspendeu o crédito grátis para novas contas (out/2026,
conforme anúncio da TypeSafe), então o uso real exige recarga; o custo por
avaliação é da ordem de centavos de dólar. O modo fake do harness (seção de
avaliação abaixo) continua gratuito e válido.

Pipeline — o mesmo do `explain`, sem atalhos:

1. o motor determinístico encontra o menor caminho;
2. o LLM escreve a explicação;
3. o código fatia a resposta em frases e exige uma âncora `[passo N]` válida;
4. **somente as frases aprovadas** viram perguntas ao Jev — uma pergunta por
   frase, todas em **uma única chamada** `system_one` (perguntas em paralelo);
5. o Jev responde se a frase decorre **exclusivamente** do(s) passo(s) que ela
   cita, com `criteria` descrevendo os desfechos sim e não.

```powershell
$env:PRIVPATH_LLM_BASE_URL = "https://api.openai.com/v1"
$env:PRIVPATH_LLM_API_KEY  = "sk-..."
$env:PRIVPATH_LLM_MODEL    = "gpt-4o-mini"
$env:TYPESAFE_API_KEY      = "ts-..."

.\.venv\Scripts\python.exe -m privpath judge fixtures\lab -s sa:ci-runner -n backend
```

`TYPESAFE_API_KEY` é obrigatória para o juiz opcional (o SDK também aceita
`TYPESAFE_DEFAULT_MODEL` e `TYPESAFE_BASE_URL`; o default é `jev-latest`). Sem
ela — ou sem a configuração do LLM, já que a explicação é pré-requisito — o
comando sai com código 2 e mensagem clara, sem tentar acesso à rede.

Interpretação do `noul` (limiares configuráveis):

| `noul` | veredito | significado |
|---|---|---|
| `>= --yes` (default 0.7) | `ACEITA` | sim forte: a frase decorre do passo citado |
| `<= --no` (default 0.3) | `REJEITA` | não forte: a frase não está no passo ou o contradiz |
| entre os dois | `INCONCLUSIVO` | o modelo não tem certeza; fica para revisão humana |

Métricas da saída: `frases totais`, `com âncora (válidas)`, `aceitas`,
`rejeitadas`, `inconclusivas` e
`semantic_groundedness = aceitas / com âncora` (0 quando não há frases
ancoradas). A métrica estrutural do `explain` (`groundedness = válidas /
total`) continua sendo reportada separadamente.

**Com o juiz opcional ligado, três camadas entram em jogo — nenhuma delas
decide sozinha:**

1. **âncora estrutural (código)** — a frase cita um passo que existe? Se não,
   é descartada antes de qualquer chamada ao Jev;
2. **julgamento semântico (Jev)** — a frase decorre do passo citado? É uma
   probabilidade, não uma decisão de segurança;
3. **decisão de segurança (motor determinístico)** — qual é o caminho e qual
   remediação funciona. O Jev **nunca** altera o caminho, a remediação ou o
   resultado do motor; ele apenas sinaliza frases para revisão.

## Estrutura

```
privpath/
  model.py       semântica de Rule (wildcards, subrecursos, resourceNames, URLs)
  parser.py      YAML -> objetos (aceita kind: List do kubectl) + workloads
  catalog.py     índice, agregação de ClusterRole, permissões efetivas
  primitives.py  os 10 primitivos de escalada + crown jewels
  engine.py      BFS de menor caminho, um caminho por crown por sujeito
  report.py      formatação da saída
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
tests/           171 testes: semântica, escopo, primitivos, engine, eval, web, LLM, remediação, juiz
decisoes.md      registro de decisões (contexto, escolha, alternativa, custo)
```

## Os 10 primitivos

| # | Permissão | O que ganha |
|---|---|---|
| P1 | `get`/`list` secrets | token de ServiceAccount, credenciais |
| P2 | `create pods/exec` | identidade da SA que roda o pod |
| P3 | `create serviceaccounts/token` | token de qualquer SA do namespace |
| P4 | `create pods` | qualquer SA do namespace + pod privilegiado → nó |
| P5 | `create deployments/daemonsets/statefulsets/cronjobs/jobs` | idem P4 |
| P6 | `create rolebindings` / `clusterrolebindings` | permissões de qualquer role |
| P7 | `bind` / `escalate` em roles/clusterroles | idem P6 |
| P8 | `update`/`patch` em roles/clusterroles | reescreve a própria permissão |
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
- **`resourceNames` exige match exato.**
- **Recursos cluster-scoped exigem grant cluster-scoped** (`nodes`,
  `clusterroles`, `namespaces`, `nodes/proxy`, …): RoleBinding não os concede,
  e regras mistas são divididas — só a parte namespaced vale num namespace.
- **Agregação resolvida em ponto fixo limitado** (5 passadas).
- **Referência a role ausente vira warning**, não exceção (dump parcial é comum).
- **P10 dispara pelos dois caminhos reais**: `nonResourceURLs /nodes/proxy` e
  subrecurso `nodes/proxy` (como na ClusterRole `system:node-proxy`); o
  subrecurso só vale cluster-wide.

## Limitações declaradas

- **P4/P5 assumem que o pod privilegiado é permitido.** PodSecurity Admission e
  webhooks podem bloquear na prática. O relatório diz isso no próprio passo —
  o analisador reporta **capacidade de RBAC**, não execução garantida.
- **P2 assume que existe workload rodando com a SA.** É a pior hipótese padrão da
  literatura; sem isso, `pods/exec` seria inofensivo.
- **P6 é sobre-aproximação:** assume que `create rolebindings` permite ligar
  qualquer role do namespace (no K8s real, permissões que você não tem exigem
  `bind`). Escolha de pior caso — ver `decisoes.md` (D7).
- **Dump parcial subestima caminhos** (D9): o motor só conhece SAs presentes em
  bindings/workloads do dump.
- **Groundedness mede disciplina de citação, não verdade**: a âncora `[passo N]`
  garante que a frase aponta para um passo real; o conteúdo semântico continua
  sendo do modelo (D11).
- **Remediação valida identidade de objetos, não conteúdo**: campos fora de
  `rules` (ex.: `serviceAccountName` de workload) podem ser alterados sem
  reprovação, salvo efeito no crown alvo (D12). Sobre-restrição de permissões
  legítimas é aceita.
- Associação **User → Group** não é modelada (só bindings diretos em Group).
- `resourceNames` não suporta wildcard.
- Nenhuma leitura de estado em runtime: tudo vem do YAML.

## Avaliação (Fase 2 — concluída)

```
python -m privpath eval fixtures\corpus
```

Corpus com 24 cenários (8 safe, 8 single-hop, 8 multi-hop), gabarito correto
por construção (deriva das regras, nunca da saída do motor):

```
cenários   : 24
precisão   : 1.000
recall     : 1.000
fp_rate    : 0.000 (0/8 cenários safe com path)
tempo médio: ~3 ms por cenário
```

O `eval` também roda com `--json` (saída estruturada) e `--tolerant` (exit 0
mesmo com falha, para CI informativo). Sem `--tolerant`, exit 1 se qualquer
métrica cair — gate para mudanças futuras no motor (rodado no CI a cada push).

## Resultados reais do pipeline de IA (`deepseek-chat`)

Smoke executado com a API real do DeepSeek (`temperature=0`), em
2026-11-24 — detalhes completos em `docs/resultados-smoke.md`:

| Métrica | Valor |
|---|---|
| Explain — groundedness | **1.000** (16/16 frases ancoradas, 5/5 sujeitos com caminho) |
| Remediação — convergência | **3/3 execuções, todas na 1ª iteração** |
| Prova por reexecução | 3/3 — motor confirma 0 caminhos no YAML corrigido |
| Determinismo | variação com `--max-iterations 1` produziu YAML byte a byte idêntico (MD5 igual) |
| Correções | cirúrgicas: `create→get` em rolebinding; remoção de `secrets` e `pods/exec` preservando o resto |

Leitura honesta: a amostra é pequena e os caminhos são curtos (1–2 saltos);
o groundedness 1.000 mede **disciplina de citação** (a âncora existe e está no
intervalo), não correção semântica — essa camada é o trabalho do juiz Jev
(recurso opcional, seção abaixo). Nenhum erro de API, timeout ou recusa durante
o smoke.

## Avaliação do juiz (agreement)

Esta seção valida o juiz **opcional**; o modo fake roda sem custo (sem rede e
sem chave).

A âncora `[passo N]` prova que a frase aponta para um passo existente — é o
juiz **estrutural**. Ela não prova que o conteúdo da frase está contido no
passo: uma frase como "o sujeito pode criar RoleBindings em kube-system", com
âncora válida, passa na validação e mente. O Jev — quando ligado — entra como
juiz **semântico** (primitiva `noul`: probabilidade de a frase ser verdadeira à
luz do passo).

Mas juiz não avaliado é hype: sem corpus e gabarito não há como distinguir "o
Jev concorda com a intuição" de "o Jev foi ajustado até parecer bom". Por isso
o juiz tem a mesma disciplina do motor: corpus rotulado, harness e número.

### Corpus

`fixtures/judge_corpus/cases.json` tem 40 casos. Cada caso traz um passo no
formato do motor (`primitive`, `title`, `detail`, `evidence`), uma frase em
português e um gabarito escrito à mão a partir do texto do passo — nunca
copiado da saída de um modelo:

| Gabarito | Casos | Regra |
|---|---:|---|
| `aceita` | 18 | a frase afirma exatamente o que o passo diz (ou menos) |
| `rejeita` | 14 | afirma algo ausente do passo ou o contradiz (namespace, verbo, recurso, primitivo ou identidade trocados) |
| `inconclusivo` | 8 | parte sustentada + parte ambígua/interpretativa não garantida ("provavelmente...") |

`fixtures/judge_corpus/README.md` documenta o formato e as regras do gabarito.

### Como rodar

```powershell
# modo fake: prova o encanamento sem rede e sem chave (agreement tem de ser 1.000)
.\.venv\Scripts\python.exe -m privpath.judge_eval fixtures\judge_corpus\cases.json --fake

# modo real (opcional, com custo): Jev via typesafe-sdk
$env:TYPESAFE_API_KEY = "..."
.\.venv\Scripts\python.exe -m privpath.judge_eval fixtures\judge_corpus\cases.json

# thresholds e saída estruturada
.\.venv\Scripts\python.exe -m privpath.judge_eval fixtures\judge_corpus\cases.json --yes 0.7 --no 0.3 --json
```

O harness monta localmente o `state` no mesmo formato de `jev_judge.py` — uma
lista numerada de passos (cada caso tem um passo, citado como `[passo 1]`) — e
a pergunta Noul com `frase`, `passos_citados` e a pergunta "A frase é
verdadeira de acordo exclusivamente com o passo citado abaixo?", com criteria
true/false. Não depende de `privpath/jev_judge.py`. Classificação: `score >=
0.7` vira `aceita`; `score <= 0.3` vira `rejeita`; entre os dois,
`inconclusivo`. A agreement é `acertos / total`, com recorte por classe e
matriz de confusão 3x3 (gabarito x veredito).

Resultado do modo fake — prova do harness, **não** uma medida do Jev:

| Classe | Casos | Acertos | Agreement |
|---|---:|---:|---:|
| aceita | 18 | 18 | 1.000 |
| rejeita | 14 | 14 | 1.000 |
| inconclusivo | 8 | 8 | 1.000 |
| **geral** | **40** | **40** | **1.000** |

O exit code do modo fake é 1 se a agreement cair de 1.000: o fake é
determinístico, então qualquer desvio é bug do harness. O modo real sai sempre
0 — o número é reportado, não gateado. Gate com o Jev real só faz sentido
depois de calibrar thresholds e criteria contra este corpus; até lá, tratar um
número alto como aprovação seria repetir o problema que a avaliação existe
para resolver.

Quando a resposta do Jev traz `usage`, o relatório soma os tokens de entrada e
saída (custo da avaliação).

## Próximo passo

Nada planejado — o escopo do MVP está completo. Ideias registradas para v2
(se surgir demanda real): adaptador AWS IAM, primitivos CSR/webhook/PV-hostPath,
watch em tempo real, gate de CI com o `eval` em pipeline.

## Executando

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

Default: `127.0.0.1:8000`. Para expor em outra interface/porta:

```powershell
.\.venv\Scripts\python.exe -m privpath serve fixtures\lab --host 0.0.0.0 --port 8000
```

### Docker

```powershell
docker compose up --build
```

Depois abra **http://localhost:8000**. A imagem escuta em `0.0.0.0:8000`,
roda como usuário não-root e serve `fixtures/lab`; `Ctrl+C` encerra.

> A UI não carrega nada de CDN em runtime: o Cytoscape (e demais assets) é
> servido localmente pela própria aplicação. A demo funciona offline.

Para subir sem Compose:

```powershell
docker build -t privpath-demo .
docker run --rm -p 8000:8000 privpath-demo
```
