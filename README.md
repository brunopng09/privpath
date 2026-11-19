# PrivPath

Analisador de **caminhos de escalada de privilégio em Kubernetes RBAC**.

Recebe um dump de RBAC (`kubectl get ... -o yaml`), monta o grafo de permissões
efetivas e responde **quem pode o quê, com evidência de onde vem cada permissão**
— e **por onde se chega ao controle do cluster**.

> Estado atual: **Fase 1 concluída** — parser, permissões efetivas, 10 primitivos
> de escalada e busca de caminho (BFS) com evidência por salto.
> Próximo: corpus com gabarito e métricas (Fase 2), depois UI e Docker (Fase 3).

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

## Estrutura

```
privpath/
  model.py      semântica de Rule (wildcards, subrecursos, resourceNames, URLs)
  parser.py     YAML -> objetos (aceita kind: List do kubectl) + workloads
  catalog.py    índice, agregação de ClusterRole, permissões efetivas
  primitives.py os 10 primitivos de escalada + crown jewels
  engine.py     BFS de menor caminho, um caminho por crown por sujeito
  report.py     formatação da saída
  cli.py        summary | subjects | who-can | can | analyze
fixtures/
  lab/          caminhos reais (2 saltos), workloads com SA privilegiada
  safe/         sem escalada (base para medir falso positivo)
  aggregation/  ClusterRole com aggregationRule
tests/          23 testes de semântica, escopo, primitivos e busca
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
  (`rolebindings`, `roles`, …) vivem em `rbac.authorization.k8s.io` — consultar
  no grupo core faz o primitivo nunca disparar (foi um bug real encontrado aqui).
- **Subrecurso não é recurso.** `create pods/exec` não implica `create pods`, e
  `pods/*` cobre `pods/exec`.
- **`resourceNames` exige match exato.**
- **Permissão de cluster-scope não é concedível por RoleBinding**
  (`nodes`, `clusterroles`, `namespaces`…), então são filtradas ao rebobinar um
  ClusterRole para um namespace.
- **Agregação resolvida em ponto fixo limitado** (5 passadas).
- **Referência a role ausente vira warning**, não exceção (dump parcial é comum).

## Limitações declaradas

- **P4/P5 assumem que o pod privilegiado é permitido.** PodSecurity Admission e
  webhooks podem bloquear na prática. O relatório diz isso no próprio passo —
  o analisador reporta **capacidade de RBAC**, não execução garantida.
- **P2 assume que existe workload rodando com a SA.** É a pior hipótese padrão da
  literatura; sem isso, `pods/exec` seria inofensivo.
- Associação **User → Group** não é modelada (só bindings diretos em Group).
- `resourceNames` não suporta wildcard.
- Nenhuma leitura de estado em runtime: tudo vem do YAML.

## Próximo passo (Fase 2)

1. Corpus de cenários com gabarito: **seguros**, **1 salto**, **multi-salto**.
2. Harness que imprime precisão, recall, taxa de falso positivo e tempo.
3. Meta: cenários seguros com **zero** falso positivo, ou o motivo documentado.
