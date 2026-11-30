# decisoes.md — registro de decisões do PrivPath

Formato: contexto, escolha, alternativa descartada, custo.

## D1 — Motor determinístico antes de LLM
O motor calcula o caminho. O contrato atual para explicação e remediação está
na [fronteira de decisão do README](README.md#fronteira-de-decisao); propostas
passam por validação de código. Alternativa: confiar a decisão ao modelo.
Custo: resultado sem base auditável.

## D2 — Escopo vem do binding, não da role
ClusterRoleBinding = cluster-wide; RoleBinding = namespace do binding, mesmo
apontando para ClusterRole. Alternativa: herdar escopo da role. Custo: falso
positivo sistemático (conceder nodes via namespace).

## D3 — Recursos cluster-scoped exigem grant cluster-scoped (2026-11-19)
`allowed()` nega recurso cluster-scoped (nodes, clusterroles, nodes/proxy, ...)
para grants namespaced, e `grants_for` restringe a RoleBinding→ClusterRole à
parte namespaced da regra (dividindo regras mistas).
Contexto: dois bugs confirmados por probe — RoleBinding direto e regra mista
rebobinada vazavam `nodes` para namespace.
Alternativa: filtrar só na rebobinação (P6). Custo: ficaria a fuga em
`grants_for` e relatórios enganosos.
Efeito: corrigiu 2 bugs de precisão sem quebrar o corpus (24/24 mantido).

## D4 — P5 com apiGroup por recurso (2026-11-19)
`WORKLOAD_CREATORS`: deployments/daemonsets/statefulsets em `apps`,
cronjobs/jobs em `batch`. Antes P5 nunca disparava (consultava grupo core).
Mesma família de bug do P6 (rolebindings vive em `rbac.authorization.k8s.io`).
Lição registrada: **recurso consultado no apiGroup errado erra em silêncio.**

## D5 — P10 também via subrecurso nodes/proxy (2026-11-19)
O K8s real autoriza proxy da kubelet por `resources: ["nodes/proxy"]`
(ClusterRole system:node-proxy), não só `nonResourceURLs`. Ambos agora
disparam node-access; o subrecurso só vale cluster-wide (D3).

## D6 — P7: escalate em roles eleva no namespace (2026-11-19)
`escalate` em `roles` equivale a poder elevar a própria role → curinga
namespaced (como P8). `bind` em roles isolado não liga nada (exige create
rolebindings, já coberto por P6) — ver D7.

## D7 — P6 é sobre-aproximação declarada
O motor assume que `create rolebindings` permite ligar QUALQUER role do
namespace. No K8s real, ligar role com permissões que você não tem exige
`bind`. Mantemos a sobre-aproximação (análise de capacidade, pior caso) e
declaramos no README — recall garantido ao custo de FP teórico em dumps
exóticos.

## D8 — Gabarito derivado das regras
O corpus deriva das regras P1..P10 e do escopo, não da saída do motor. P7 não
ancora gabarito: as regras não fixam o escopo de `bind`/`escalate`, então nenhum
cenário depende exclusivamente desse primitivo. Agente de cenário não pode
editar o motor. Alternativa: gabarito da saída. Custo: validação circular,
métrica inútil.

## D9 — Duração do agente de identidade depende do dump
`service_accounts_in` só conhece SAs presentes em bindings/workloads do dump.
Cenários do corpus dão à SA alvo um binding inofensivo para o token existir.
Limitação declarada: dump parcial subestima caminhos.

## D10 — Ordem de sacrifício
Corta funcionalidade, nunca avaliação. Sem corpus + métricas, o projeto é demo.

## D11 — Groundedness mede disciplina, não verdade (2026-11-19)
A distinção entre âncora e veracidade, e a métrica `groundedness`, estão
descritas na [fronteira de decisão do README](README.md#fronteira-de-decisao).
Alternativa: NLI/validação semântica por modelo. Custo: modelo avaliando modelo,
regressão de confiança.

## D12 — Remediação verificada por reexecução (2026-11-19)
O LLM devolve o dump inteiro corrigido. Antes de aceitar: (a) multiset de
(kind, namespace, name) idêntico ao original — o fix remove PERMISSÕES, não
objetos; (b) sujeito-alvo continua em algum binding; (c) o MOTOR reexecuta sobre
o YAML proposto. Convergência = zero caminhos para o crown alvo. Máximo 3
iterações; sem convergência, o resultado é registrado e o comando sai com
exit 1. O YAML gravado é sempre o que passou nas duas validações, byte-a-byte.
Alternativa: aplicar diff textual proposto pelo LLM. Custo: diff sem prova.

## D13 — Transporte injetável no cliente LLM (2026-11-19)
LLMClient(config, transport=None) repassa o transporte ao httpx.Client. Todo
teste roda com httpx.MockTransport: zero rede, zero custo, zero flakiness. A
bateria com API real é integração, não unidade. Alternativa: mockar o módulo.
Custo: testes que não exercitam o código real do cliente.

## D14 — Cytoscape vendado, sem CDN em runtime (2026-11-19)
O arquivo minificado entra no repositório (373 KB) e é servido como static. A
demo funciona offline e o avaliador que clona não depende de internet. Sem
nenhuma chamada externa em HTML/CSS/JS. Alternativa: CDN. Custo: demo quebrada
offline e privacidade do visitante vazando pra terceiros.

## D15 — Snapshot estático na UI (2026-11-19)
A análise roda UMA vez na criação da app; mudanças no YAML exigem reiniciar o
processo. Alternativa: watch/re-análise a cada request. Custo: complexidade de
concorrência num produto cuja fonte é um dump estático por natureza.

## D16 — Jev, substituída por D18 (2026-11-19)

A justificativa vigente está em D18.

## D17 — Avaliação do juiz (2026-11-19)
O juiz tem corpus próprio: 40 frases com gabarito (18 aceita, 14 rejeita,
8 inconclusivo — incluindo casos sutis: namespace trocado, subrecurso≠recurso,
extrapolação plausível). O harness `judge_eval` mede agreement com matriz de
confusão 3x3. Modo fake (determinístico, derivado do gabarito) testa o
encanamento; o resultado real exige `TYPESAFE_API_KEY` e calibração separada
da validação. Ajustar thresholds no mesmo corpus usado para reportar agreement
gera overfitting. Alternativa: adotar o juiz sem medição. Custo: não haveria
uma medida de concordância com gabarito.

## D18 — Jev como recurso opcional (2026-11-24)
O Jev fica como verificação semântica opcional para frases da explicação. O
produto continua usando o motor determinístico e os comandos `explain` e
`remediate` sem depender desse serviço. O Jev depende de uma credencial separada
de um terceiro e o uso real é pago. A TypeSafe suspendeu o crédito grátis para
novas contas em outubro de 2026, conforme anúncio da empresa; uma avaliação
custa da ordem de centavos de dólar. A análise verificável do projeto não exige
o Jev, que pode ser habilitado por quem precisa da verificação semântica
adicional com `TYPESAFE_API_KEY`.

A D16 registrava o contraste usado na revisão: o motor teve 24/24 no corpus de
avaliação, enquanto o Jev obteve 67,8% de acerto em benchmark. Alternativa:
manter o Jev como camada central. Custo: dependência paga de terceiro no caminho
crítico e barreira de entrada para demo e avaliação. Nada foi removido:
`judge`, o corpus, o harness e o modo fake gratuito continuam disponíveis.

