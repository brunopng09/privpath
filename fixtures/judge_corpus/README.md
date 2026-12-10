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
  "id": "case-41",
  "passo": {
    "primitive": "P1",
    "title": "lê secrets em backend (get)",
    "detail": "lê os Secrets do namespace backend; conteúdo não está no dump; obter token de serviceaccount/payments-admin exige que exista um Secret de token legado",
    "evidence": "RoleBinding/secret-reader-binding (ns backend) -> Role/secret-reader (ns backend)",
    "conditional_reason": "token de ServiceAccount depende de Secret legado; clusters modernos usam tokens projetados sem Secret"
  },
  "frase": "O sujeito lê secrets em backend; obter o token da serviceaccount/payments-admin depende de existir um Secret de token legado.",
  "gabarito": "aceita",
  "nota": "aceita: a frase reproduz a condição e não afirma que o token existe."
}
```

Campos obrigatórios: `id`, `passo` (`primitive`, `title`, `detail`, `evidence`),
`frase` e `gabarito`. `conditional_reason` é opcional e pode ser string ou
`null`; `nota` também é opcional e explica a classificação. Campos
desconhecidos, IDs duplicados e strings vazias são rejeitados pelo harness.

Cada caso é julgado como um caminho de um único passo: o harness envia o passo
como `passo: 1` no `state` e cita `passos_citados: [1]` na pergunta Noul.

## Regras do gabarito

- **aceita** — a frase afirma exatamente o que o passo diz (ou menos). Não
  acrescenta recurso, verbo, namespace, identidade nem conclusão ausente.
- **rejeita** — a frase afirma algo que não está no passo ou o contradiz:
  invenção, recurso extra, verbo extra, namespace trocado, primitivo trocado,
  nome de ServiceAccount trocado, escopo invertido, ou garantia explícita sobre
  um efeito que o passo marca como condicional.
- **inconclusivo** — a frase é parcialmente verdadeira **e** parcialmente
  ambígua, ou adiciona uma interpretação razoável mas não garantida pelo passo
  (por exemplo "provavelmente permite ...", "pode expor ..."). Também cobre a
  hipótese condicional apresentada como capacidade disponível sem afirmar
  garantia. Um hedge sobre um fato que o passo afirma não torna a frase
  inconclusiva por si só; o que pesa é a parte não sustentada.
- Se o passo tem `conditional_reason`, uma frase que apresenta o efeito como
  garantido não é sustentada. A frase precisa preservar a condição ou receber
  gabarito `rejeita`/`inconclusivo`, conforme o que mais ela afirma.
- P1 prova a leitura de Secrets, não o conteúdo: o dump não carrega Secrets.
  Afirmar credenciais ou tokens específicos como fato é `inconclusivo` (ou
  `rejeita`, se houver garantia explícita). P4/P5 provam identidade; acesso ao
  nó depende de admissão/PodSecurity. P6/P7 e P8 sem `escalate` são hipóteses.

## Distribuição

| Classe | Casos |
|---|---|
| aceita | 13 |
| rejeita | 15 |
| inconclusivo | 16 |
| **total** | **44** |

Os IDs vão de `case-01` a `case-44`. Os passos são realistas: alguns derivam de
`fixtures/lab` (backend, payments-api, payments-admin, kube-system) e outros são
sintéticos, mas todos têm a mesma forma de um `Step` do motor. Os casos 41–44
foram adicionados para cobrir condições de P1, P6 e P8; casos antigos de P1,
P4, P6, P7 e P8 foram alinhados às mesmas condições, com os rótulos revisados.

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
