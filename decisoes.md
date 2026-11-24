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

## D11 — Groundedness mede disciplina, não verdade (2026-11-19)
A validação de `explain` verifica que cada frase cita um passo REAL do caminho
([passo N] em 1..depth). Isso garante ancoração estrutural, não factualidade:
uma frase inventada com âncora válida passa. A métrica reportada mede disciplina
de citação. É por isso que a remediação (D12) é decidida por reexecução, nunca
por confiança na prosa. Alternativa: NLI/validação semântica por modelo. Custo:
modelo avaliando modelo, regressão de confiança.

## D12 — Remediação verificada por reexecução (2026-11-19)
O LLM devolve o dump inteiro corrigido. Antes de aceitar: (a) multiset de
(kind, namespace, name) idêntico ao original — o fix remove PERMISSÕES, não
objetos; (b) sujeito-alvo continua em algum binding; (c) o MOTOR reexecuta sobre
o YAML proposto. Convergência = zero caminhos para o crown alvo. Máximo 3
iterações; sem convergência, registro honesto + exit 1. O YAML gravado é sempre
o que passou nas duas validações, byte-a-byte. Alternativa: aplicar diff textual
proposto pelo LLM. Custo: diff cego sem prova — exatamente o que o projeto
rejeita.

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

## D16 — Jev como juiz opcional, nunca decisor (2026-11-19; revisto em 2026-11-24)
O Jev (TypeSafe, modelo "System One") é um **plugin opcional** que atua
exclusivamente na camada semântica: "esta frase decorre do passo citado?" —
pergunta Noul com probabilidade. Thresholds 0.7/0.3 com faixa inconclusiva →
revisão humana. As decisões de segurança (existe caminho? a correção funcionou?)
permanecem do motor determinístico: probabilidade não compete com certeza exata
(avaliação do motor: 24/24). Alternativa: Jev decidindo o que é vulnerável.
Custo: regressão de arquitetura — trocar zero erros medidos por 67,8% de acerto
em benchmark.
Motivo do rebaixamento de camada visível para recurso opcional (D18): (a)
depende de credencial de terceiro com cobrança e sem crédito grátis para novas
contas desde out/2026; (b) o valor central do projeto — motor verificável + IA
verificada — não depende dele; (c) quem quiser maior garantia semântica liga o
recurso por conta própria.

## D17 — Juiz avaliado antes de confiado (2026-11-19)
O juiz tem corpus próprio: 40 frases com gabarito (18 aceita, 14 rejeita,
8 inconclusivo — incluindo casos sutis: namespace trocado, subrecurso≠recurso,
extrapolação plausível). O harness `judge_eval` mede agreement com matriz de
confusão 3x3. Modo fake (determinístico, derivado do gabarito) prova o
encanamento; o número REAL com a API exige TYPESAFE_API_KEY e calibração
separada da validação (thresholds ajustados no mesmo corpus que reporta = 
overfitting). Alternativa: adotar o juiz sem medição. Custo: hype sem
engenharia — exatamente o que o projeto rejeita.

## D18 — Jev rebaixado a recurso opcional (2026-11-24)
O Jev deixa de ser camada visível do produto e passa a **plugin opcional** de
veracidade adicional. O núcleo vendido é o motor determinístico + IA verificada
(`explain`/`remediate`); o juiz é um extra que quem quiser liga. Motivo: (a) o
juiz depende de credencial de terceiro com cobrança e a TypeSafe suspendeu o
crédito grátis para novas contas desde out/2026 (anúncio da TypeSafe), então o
uso real exige recarga; (b) o valor central do projeto — análise verificável —
não depende dele; (c) quem quiser maior garantia semântica liga por conta
própria (TYPESAFE_API_KEY separada; custo por avaliação ~centavos de dólar).
Alternativa: manter o Jev como camada central. Custo: dependência paga de
terceiro no caminho crítico e barreira de entrada para demo e avaliação. Nada
foi removido: `judge`, o corpus e o harness continuam disponíveis, e o modo
fake continua gratuito. A decisão técnica do D16 permanece: o Jev nunca decide.

