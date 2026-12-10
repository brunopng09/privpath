# Juiz semântico Jev

O comando `judge` usa o Jev (`System One`), modelo de decisão da TypeSafe AI,
para verificar se uma frase da explicação decorre do passo que ela cita. É um
recurso opcional: `analyze`, `explain` e `remediate` funcionam sem ele. O Jev
retorna `noul`, uma probabilidade calibrada entre 0 e 1 de resposta “sim”, e
não redige texto. O efeito desse veredito sobre a análise está descrito na
[fronteira de decisão do README](../README.md#fronteira-de-decisao).

## Pipeline

O pipeline de `judge` segue a explicação de `explain` e acrescenta uma
verificação semântica.

1. O motor determinístico encontra o menor caminho.
2. O LLM escreve a explicação.
3. O código separa a resposta em frases e exige uma âncora `[passo N]` válida.
   Descarta frases cuja âncora não corresponda a um passo existente.
4. Cada frase aprovada gera uma pergunta ao Jev. O cliente envia as perguntas
   em paralelo, numa única chamada a `system_one`. O `state` leva
   `conditional_reason` de cada passo (string ou `null`), e as instruções da
   pergunta incluem a regra de que um efeito condicional tratado como garantido
   não é apoiado pelo passo.
5. O Jev verifica se cada frase decorre exclusivamente dos passos citados.
   `criteria` descreve os resultados sim e não.

Para a distinção entre ancoragem estrutural e veracidade semântica, consulte o
[contrato de explicação do README](../README.md#fronteira-de-decisao).

## Configuração

O comando precisa da configuração normal do LLM. A explicação é gerada antes
da chamada ao Jev.

| Variável | Obrigatória | Descrição |
|---|---|---|
| `PRIVPATH_LLM_BASE_URL` | não | Raiz da API; default `https://api.openai.com/v1` |
| `PRIVPATH_LLM_API_KEY` | sim | Chave enviada como `Authorization: Bearer ...` |
| `PRIVPATH_LLM_MODEL` | sim | Modelo enviado no campo `model` |
| `TYPESAFE_API_KEY` | sim | Chave separada da TypeSafe AI (`console.typesafe.ai`) |
| `TYPESAFE_DEFAULT_MODEL` | não | Modelo do SDK; default `jev-latest` |
| `TYPESAFE_BASE_URL` | não | Base URL opcional do SDK |

O crédito grátis da TypeSafe para novas contas foi suspenso em outubro de 2026,
conforme anúncio da empresa. O uso real exige recarga. Uma avaliação custa da
ordem de centavos de dólar. Sem o LLM ou `TYPESAFE_API_KEY`, o comando encerra
com código 2 e não acessa a rede.

```powershell
$env:PRIVPATH_LLM_BASE_URL = "https://api.openai.com/v1"
$env:PRIVPATH_LLM_API_KEY  = "sk-..."
$env:PRIVPATH_LLM_MODEL    = "gpt-4o-mini"
$env:TYPESAFE_API_KEY      = "ts-..."

.\.venv\Scripts\python.exe -m privpath judge fixtures\lab -s sa:ci-runner -n backend
```

## Thresholds

Os thresholds podem ser configurados com `--yes` e `--no`. Os defaults são 0.7 e 0.3:

| `noul` | Veredito | Significado |
|---|---|---|
| `>= --yes` (default 0.7) | `ACEITA` | A frase decorre do passo citado |
| `<= --no` (default 0.3) | `REJEITA` | A frase não consta do passo ou o contradiz |
| Entre os dois | `INCONCLUSIVO` | O modelo não tem certeza; encaminha para revisão humana |

O relatório conta as frases totais, as que têm âncora válida, as aceitas,
rejeitadas e inconclusivas. `semantic_groundedness` é `aceitas / com âncora`
(0 quando nenhuma frase tem âncora). A métrica estrutural do `explain`,
`groundedness = válidas / total`, continua separada.

## Corpus e harness

`fixtures/judge_corpus/cases.json` contém 44 casos. Cada um traz um passo com
`primitive`, `title`, `detail` e `evidence`, uma frase em português e um
gabarito escrito à mão com base no passo, não na saída de um modelo. O campo
opcional `conditional_reason` (string ou `null`) documenta hipóteses, como
token de ServiceAccount condicional a Secret legado, acesso ao nó por
admissão/PodSecurity, P6/P7 e P8 sem `escalate`. Os IDs vão de `case-01` a
`case-44`; casos antigos sem o campo continuam válidos.

| Gabarito | Casos | Regra |
|---|---:|---|
| `aceita` | 13 | A frase afirma o que o passo diz, ou menos, inclusive quando reproduz a condição |
| `rejeita` | 15 | Afirma algo ausente ou contraditório: namespace, verbo, recurso, primitivo, identidade trocados, ou garantia explícita sobre efeito condicional |
| `inconclusivo` | 16 | Combina parte sustentada com uma parte ambígua ou não garantida; inclui hipótese condicional apresentada como capacidade sem garantia explícita |

P1 prova a leitura de Secrets, não o conteúdo: o dump não carrega Secrets, então
afirmar credenciais ou tokens específicos como fato é `inconclusivo` (ou
`rejeita`, quando há garantia explícita). P4/P5 provam identidade; acesso ao nó
depende de admissão/PodSecurity.

O harness monta localmente o `state` no formato de `jev_judge.py`. Cada caso
tem um passo, citado como `[passo 1]`. O `state` inclui o `conditional_reason`
do passo; a pergunta Noul inclui `frase`, `passos_citados`, a regra condicional
e “A frase é verdadeira de acordo exclusivamente com o passo citado abaixo?”,
com `criteria` para true/false. A avaliação não depende de
`privpath/jev_judge.py`.

A classificação usa `score >= 0.7` para `aceita`, `score <= 0.3` para
`rejeita` e os valores intermediários para `inconclusivo`. `agreement` é
`acertos / total`. O relatório também mostra a agreement por classe e a matriz
de confusão 3x3 (gabarito x veredito).

```powershell
# Fake: testa o harness sem rede nem chave
.\.venv\Scripts\python.exe -m privpath.judge_eval fixtures\judge_corpus\cases.json --fake

# Avaliação real, opcional e paga
$env:TYPESAFE_API_KEY = "ts-..."
.\.venv\Scripts\python.exe -m privpath.judge_eval fixtures\judge_corpus\cases.json

# Thresholds e saída estruturada
.\.venv\Scripts\python.exe -m privpath.judge_eval fixtures\judge_corpus\cases.json --yes 0.7 --no 0.3 --json
```

Resultado do modo fake:

| Classe | Casos | Acertos | Agreement |
|---|---:|---:|---:|
| `aceita` | 13 | 13 | 1.000 |
| `rejeita` | 15 | 15 | 1.000 |
| `inconclusivo` | 16 | 16 | 1.000 |
| Geral | 44 | 44 | 1.000 |

O fake é determinístico e deriva do gabarito. O resultado 1.000 verifica o
harness, não o Jev. O modo fake retorna código 1 se a agreement cair de
1.000; o modo real sempre retorna 0 e reporta o número, sem usá-lo como gate.
Um gate com o Jev real só faz sentido depois de calibrar thresholds e
`criteria` contra o corpus. Ajustar e reportar no mesmo corpus produz
overfitting.

Quando a resposta do Jev inclui `usage`, o relatório soma tokens de entrada e de saída para estimar o custo da avaliação.
