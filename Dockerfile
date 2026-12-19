FROM python:3.12-slim@sha256:83a3d520b9b3bb2e3e81f8fec33f263e4f51c64f08673e16aba0830a2d4a5a4b AS build
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY xtraploit ./xtraploit
RUN pip install --no-cache-dir uv==0.13.9 && uv sync --frozen --no-dev --no-editable
FROM python:3.12-slim@sha256:83a3d520b9b3bb2e3e81f8fec33f263e4f51c64f08673e16aba0830a2d4a5a4b
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
RUN mkdir /data && chown 10001:10001 /data
ENV XTRAPLOIT_DB=/data/research.sqlite PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
CMD ["/app/.venv/bin/uvicorn","xtraploit.api:create_app","--factory","--host","0.0.0.0","--port","8765","--no-proxy-headers","--no-access-log"]
