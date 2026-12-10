# PrivPath — imagem de demo (CLI + UI).
# Single-stage de propósito: a demo serve a UI e o dump de fixtures/lab,
# não precisa de toolchain de build no runtime final.

FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# Usuário sem privilégios; o código é copiado já com o dono correto.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser

# Copia o projeto inteiro (fixtures/lab entra: é o dump servido por padrão).
COPY --chown=appuser:appuser . .

# Instala o pacote + dependências de runtime (pyyaml, fastapi, uvicorn, jinja2).
RUN pip install --no-cache-dir .

USER appuser

EXPOSE 8000

# Bind em 0.0.0.0 dentro do container para funcionar atrás do mapeamento de
# porta do Docker. Isso não adiciona autenticação nem define a exposição no
# host; o compose publica apenas em 127.0.0.1.
CMD ["python", "-m", "privpath", "serve", "fixtures/lab", "--host", "0.0.0.0", "--port", "8000"]
