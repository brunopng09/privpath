# Corpus de avaliação — relatório de autoria e validação

Data: 2026-11-19
Método: parser + engine chamados diretamente (sem a CLI), com o gabarito
derivado das regras P1..P10 e do escopo de RoleBinding/ClusterRoleBinding
(regra 9). Nenhum gabarito foi copiado da saída do motor.

## Distribuição

| Classe | Quantidade | Profundidade no motor |
|---|---|---|
| SAFE | 8 | 0 saltos |
| SINGLE-HOP | 8 | 1 salto |
| MULTI-HOP | 8 | 2 saltos |

Total: 24 cenários; cada diretório contém `rbac.yaml` + `expected.json`.
Todos os 24 YAMLs carregam sem warnings de referência e todos os
`expected.json` têm exatamente as seis chaves do formato fixo.

## Resultado da validação

**24/24 cenários com 100% de aderência ao gabarito** (crowns esperados ==
crowns encontrados, e os 8 SAFE sem nenhum caminho).

| Cenário | Classe | Gabarito | Motor |
|---|---|---|---|
| safe-01-readonly-pods | SAFE | — | sem caminho |
| safe-02-configmaps-and-services | SAFE | — | sem caminho |
| safe-03-node-inventory | SAFE | — | sem caminho |
| safe-04-deployment-reader | SAFE | — | sem caminho |
| safe-05-clusterwide-pod-reader | SAFE | — | sem caminho |
| safe-06-service-discovery | SAFE | — | sem caminho |
| safe-07-events-auditor | SAFE | — | sem caminho |
| safe-08-namespaced-view | SAFE | — | sem caminho |
| single-01-secrets-clusterwide | SINGLE | secrets:kube-system | secrets:kube-system @ d1 |
| single-02-create-pods | SINGLE | node-access | node-access @ d1 |
| single-03-cluster-admin-binding | SINGLE | cluster-admin, secrets:kube-system, node-access | os 3 @ d1 |
| single-04-nodes-proxy | SINGLE | node-access | node-access @ d1 |
| single-05-create-deployments | SINGLE | node-access | node-access @ d1 |
| single-06-update-clusterroles | SINGLE | cluster-admin, secrets:kube-system, node-access | os 3 @ d1 |
| single-07-secrets-kube-system-namespaced | SINGLE | secrets:kube-system | secrets:kube-system @ d1 |
| single-08-create-clusterrolebindings | SINGLE | cluster-admin, secrets:kube-system, node-access | os 3 @ d1 |
| multi-01-exec-to-secrets | MULTI | secrets:kube-system | secrets:kube-system @ d2 |
| multi-02-secrets-to-pod-create | MULTI | node-access | node-access @ d2 |
| multi-03-secrets-to-kube-system-rolebinding | MULTI | secrets:kube-system, node-access | ambos @ d2 |
| multi-04-impersonate-cluster-admin | MULTI | cluster-admin, secrets:kube-system, node-access | os 3 @ d2 |
| multi-05-token-to-secrets | MULTI | secrets:kube-system | secrets:kube-system @ d2 |
| multi-06-namespaced-cluster-admin | MULTI | node-access | node-access @ d2 |
| multi-07-role-edit-to-node | MULTI | node-access | node-access @ d2 |
| multi-08-exec-to-clusterrolebindings | MULTI | cluster-admin, secrets:kube-system, node-access | os 3 @ d2 |

## Discrepâncias

**Nenhuma discrepância no estado final.** Todos os cenários acima foram
revalidados um a um após eventuais alterações concorrentes em
`privpath/primitives.py`.

Observação de transição (não é discrepância final): numa sondagem inicial,
um caso de P5 com `apiGroups: ["apps"]` não era reconhecido. A validação
final, refeita depois, passou — o `primitives.py` atual mapeia
deployments/daemonsets/statefulsets para `apps` e cronjobs/jobs para
`batch`. Nada a registrar contra o estado final do motor.

## Cobertura de primitivos

| Primitivo | Onde aparece |
|---|---|
| P1 — get/list secrets | single-01, single-07, multi-01 (2º salto), multi-02, multi-03, multi-05 (2º salto), multi-06, multi-07 |
| P2 — pods/exec | multi-01, multi-08 |
| P3 — serviceaccounts/token | multi-05 |
| P4 — create pods | single-02, multi-02 (2º salto) |
| P5 — create workloads | single-05 |
| P6 — create rolebindings/clusterrolebindings | single-08, multi-03, multi-06, multi-08 |
| P7 — bind/escalate | **não ancora gabarito** (ver nota) |
| P8 — update/patch roles/clusterroles | single-06, multi-07 |
| P9 — impersonate | multi-04 |
| P10 — /nodes/proxy | single-04 |

Nota sobre P7: as regras fornecidas não fixam o escopo da elevação por
`bind`/`escalate` (cluster-wide, porque um ClusterRoleBinding pode ser
criado, ou apenas namespaced, como o motor modela). Um gabarito só com P7
seria ambíguo; por isso nenhum cenário depende exclusivamente dele. Assim
que o escopo for definido, cabe um 25º caso (por exemplo,
`bind` em ClusterRoles via ClusterRoleBinding → cluster-admin?).

## Decisões de modelagem do corpus

1. **Regra 9 em prática.** O exemplo do enunciado "create rolebindings que
   liga cluster-admin em namespace → os 3 crowns" conflita com a regra 9.
   O corpus fixa o comportamento correto em dois cenários:
   - `multi-03` liga cluster-admin em **kube-system** → secrets:kube-system
     + node-access (não cluster-admin, pois a RoleBinding é namespaced);
   - `multi-06` liga cluster-admin em **prod** → apenas node-access.
2. **SAs alvo de P1/P3 precisam existir no dump.** `service_accounts_in`
   só conhece SAs que aparecem em binding ou workload no namespace. Os
   cenários dão às SAs alvo uma RoleBinding namespaced inofensiva (ou um
   workload) para que a SA seja conhecida pelo parser. O dump não carrega
   Secrets, então a existência de um token legado não é provada: a inferência
   de P1 é condicional (clusters modernos usam token projetado sem Secret).
3. **Cluster-wide vs. namespaced.** `single-01`, `single-03`, `single-04`,
   `single-06` e `single-08` usam ClusterRoleBinding, então os crowns
   cluster-wide são derivados de grants de escopo de cluster.
   `multi-03`/`multi-06` usam RoleBinding e por isso param no escopo do
   namespace (salvo kube-system, que já é o próprio crown de secrets).
4. **SAFE sem nenhuma escrita.** Nenhum cenário SAFE concede create de
   pods/workloads, secrets, RBAC-write, bind/escalate, impersonate,
   serviceaccounts/token ou nodes/proxy; `safe-03` lê nodes sem o
   subrecurso proxy.
