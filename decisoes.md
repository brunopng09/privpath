# decisoes.md — registro de decisões do PrivPath

Formato: contexto, escolha, alternativa descartada, custo.

## D1 — Motor determinístico antes de LLM
Motor acha o caminho; LLM só explica e propõe correção, validada por código.
Alternativa: LLM decidir. Custo: seria indefensável em auditoria.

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

## D8 — Gabarito correto por construção
O corpus é derivado das regras (P1..P10 + escopo), nunca da saída do motor.
Agente de cenário não pode editar o motor. Alternativa: gabarito da saída.
Custo: validação circular, métrica inútil.

## D9 — Duração do agente de identidade depende do dump
`service_accounts_in` só conhece SAs presentes em bindings/workloads do dump.
Cenários do corpus dão à SA alvo um binding inofensivo para o token existir.
Limitação declarada: dump parcial subestata caminhos.

## D10 — Ordem de sacrifício
Corta funcionalidade, nunca avaliação. Sem corpus + métricas, o projeto é demo.
