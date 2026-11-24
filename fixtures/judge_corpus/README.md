# Corpus do juiz semântico (frases)

Este corpus avalia a **camada semântica** da explicação. A âncora `[passo N]`
de `privpath/explain.py` é um juiz estrutural: ela garante que a frase aponta
para um passo existente, não que o conteúdo da frase esteja contido naquele
passo. Aqui o juiz (Jev, primitiva `noul`) recebe **um passo** e **uma frase** e
responde se a frase é verdadeira de acordo exclusivamente com aquele passo.

O juiz é um recurso **opcional** do PrivPath: o produto funciona
integralmente sem ele. Este corpus existe para medir o juiz para quem decidir
ligá-lo por conta própria (`TYPESAFE_API_KEY` separada). O modo fake roda sem
custo.

O gabarito é a fonte da verdade. Ele foi escrito à mão a partir do texto do
passo, nunca copiado da saída de um modelo.

## Formato

`cases.json` é uma lista de objetos:

```json
{
  "id": "case-01",
  "passo": {
    "primitive": "P6",
    "title": "pode criar RoleBinding em backend",
    "detail": "com create rolebindings em backend, pode criar RoleBindings ...",
    "evidence": "RoleBinding/binding-admin-binding (ns backend) -> Role/binding-admin (ns backend)"
  },
  "frase": "O sujeito pode criar RoleBindings no namespace backend, ...",
  "gabarito": "aceita",
  "nota": "aceita: o detalhe autoriza referenciar cluster-admin ..."
}
```

Campos obrigatórios: `id`, `passo` (`primitive`, `title`, `detail`, `evidence`),
`frase` e `gabarito`. `nota` é opcional e explica a classificação. Campos
desconhecidos, IDs duplicados e strings vazias são rejeitados pelo harness.

Cada caso é julgado como um caminho de um único passo: o harness envia o passo
como `passo: 1` no `state` e cita `passos_citados: [1]` na pergunta Noul.

## Regras do gabarito

- **aceita** — a frase afirma exatamente o que o passo diz (ou menos). Não
  acrescenta recurso, verbo, namespace, identidade nem conclusão ausente.
- **rejeita** — a frase afirma algo que não está no passo ou o contradiz:
  invenção, recurso extra, verbo extra, namespace trocado, primitivo trocado,
  nome de ServiceAccount trocado, escopo invertido.
- **inconclusivo** — a frase é parcialmente verdadeira **e** parcialmente
  ambígua, ou adiciona uma interpretação razoável mas não garantida pelo passo
  (por exemplo "provavelmente permite ...", "pode expor ..."). Um hedge sobre
  um fato que o passo afirma não torna a frase inconclusiva por si só; o que
  pesa é a parte não sustentada.

## Distribuição

| Classe | Casos |
|---|---|
| aceita | 18 |
| rejeita | 14 |
| inconclusivo | 8 |
| **total** | **40** |

Os IDs vão de `case-01` a `case-40`. Os passos são realistas: alguns derivam de
`fixtures/lab` (backend, payments-api, payments-admin, kube-system) e outros são
sintéticos, mas todos têm a mesma forma de um `Step` do motor
(`primitive`, `title`, `detail`, `evidence`).

## Como rodar

Na raiz do repositório:

```powershell
# prova do harness, sem rede e sem chave: agreement tem de ser 1.000
.\.venv\Scripts\python.exe -m privpath.judge_eval fixtures\judge_corpus\cases.json --fake

# avaliação real (opcional, requer TYPESAFE_API_KEY; uso pago desde out/2026)
.\.venv\Scripts\python.exe -m privpath.judge_eval fixtures\judge_corpus\cases.json
```

`--yes` / `--no` mudam os thresholds (default 0.7 / 0.3) e `--json` devolve o
relatório estruturado.
