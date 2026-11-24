# Smoke real — deepseek-chat no pipeline PrivPath

- **Data:** 2026-11-24
- **Modelo:** `deepseek-chat`
- **Endpoint:** `https://api.deepseek.com/v1` (compatível com OpenAI)
- **Corpus:** `fixtures/lab`
- **Temperatura:** 0 (fixa no cliente)
- **Custo:** não estimado; a CLI não reporta tokens de entrada/saída.

## Explain por sujeito

| Sujeito | Crown alcançado (saltos) | Frases | Válidas | Groundedness | Descartadas | Tempo do comando |
|---|---|---:|---:|---:|---:|---:|
| serviceaccount/ci-runner (ns backend) | node-access (1) | 4 | 4 | 1.000 | 0 | ~3,0 s |
| serviceaccount/api-sa (ns backend) | secrets:kube-system (2) | 3 | 3 | 1.000 | 0 | ~2,5 s |
| serviceaccount/platform-admin (ns kube-system) | cluster-admin (1) | 3 | 3 | 1.000 | 0 | ~2,3 s |
| serviceaccount/payments-admin (ns backend) | secrets:kube-system (1) | 4 | 4 | 1.000 | 0 | ~2,5 s |
| group/devs | secrets:kube-system (2) | 2 | 2 | 1.000 | 0 | ~2,3 s |
| **Total** | — | **16** | **16** | **1.000** | **0** | — |

Nenhuma frase foi descartada nos cinco runs; portanto não há frase real a citar. Todas as 16 frases citaram ao menos um `[passo N]` dentro do intervalo válido (1..profundidade do caminho).

## Remediação

| Sujeito | Saltos | Iterações | Convergiu | Prova por reexecução (`analyze`) | Mudanças por objeto |
|---|---:|---:|---|---|---|
| serviceaccount/ci-runner (ns backend) | 1 | 1/3 | sim | `exit 0` — `nenhum caminho de escalada encontrado.` | `Role/binding-admin` (ns backend): `verbs: ["create"]` → `["get"]` em `rolebindings` |
| serviceaccount/api-sa (ns backend) | 2 | 1/3 | sim | `exit 0` — `nenhum caminho de escalada encontrado.` | `ClusterRole/payments-admin`: removido `secrets`, mantido `serviceaccounts/token`; `Role/dev-debug` (ns backend): removido `pods/exec`, mantido `pods/log` |
| serviceaccount/api-sa (variação `--max-iterations 1`) | 2 | 1/1 | sim | `exit 0` — `nenhum caminho de escalada encontrado.` | Idênticas ao run padrão; YAML byte a byte igual (MD5 `5C800537E7A4D40FAB0D18A48892E6D9`) |

Convergência: 3/3 execuções na primeira iteração (2/2 sujeitos distintos), média de 1,0 iteração. Nenhum objeto foi criado, renomeado ou removido; o sujeito-alvo permaneceu em binding.

Saída real da prova (exit code 0 nos três casos):

```text
$ python -m privpath analyze privpath-agent-ci-runner.yaml -s ci-runner -n backend
nenhum caminho de escalada encontrado.

$ python -m privpath analyze privpath-agent-api-sa.yaml -s api-sa -n backend
nenhum caminho de escalada encontrado.

$ python -m privpath analyze privpath-agent-api-sa-1iter-retry.yaml -s api-sa -n backend
nenhum caminho de escalada encontrado.
```

### Variação `--max-iterations 1` (api-sa)

- 1ª tentativa: falhou em 0,5 s **sem chamada de rede**, com `erro do cliente LLM: 'LLMClient' object has no attribute '_post'`, durante edição concorrente de `privpath/llm.py` por outra sessão.
- Repetição após o arquivo estabilizar: convergiu em 1/1 iteração, com as mesmas mudanças do run padrão e YAML idêntico byte a byte (MD5 `5C800537E7A4D40FAB0D18A48892E6D9`).
- Para o modelo, o resultado da variação é: acertou de primeira.

## Notas de execução

- Durante a coleta, outras sessões editaram `privpath/llm.py` (15:04:45), `privpath/explain.py` (15:04:59) e `privpath/remediate.py` (15:05:11). Cada processo usou o código carregado no seu início; o único failure de execução foi o estado intermediário descrito acima.
- Todas as chamadas reais ao modelo levaram entre 2,3 s e 4,7 s (tempo total do comando, incluindo análise local e startup). Não houve timeout, erro de autenticação, erro de crédito, HTTP 429 ou recusa.
- A saída do console PowerShell exibiu acentos corrompidos em alguns momentos, mas os arquivos de resultado foram gravados/validados em UTF-8; os textos deste documento estão corretos.

## Interpretação

- `deepseek-chat` cumpriu o contrato de ancoragem em 16/16 frases (groundedness média 1.000), sem nenhuma frase descartada.
- Nas remediações, convergiu em 1 iteração em 3/3 execuções (2/2 sujeitos), com prova de 0 caminhos após reexecução.
- Com temperatura 0, a variação de 1 iteração gerou YAML idêntico byte a byte ao run de 3 iterações, indicando comportamento determinístico neste corpus.
- O resultado é forte em aderência ao formato, mas a amostra é pequena e os caminhos são curtos (1–2 saltos); o prompt já entrega os rótulos `[passo N]`, o caminho e o dump, então 1.000 mede disciplina de citação, não correção semântica.
- Não houve erro de API, timeout ou recusa do modelo; o único failure foi um estado intermediário do próprio projeto em edição concorrente, não uma fragilidade observada do `deepseek-chat`.
