FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv
FROM python:3.14-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

FROM base AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PYTHON_DOWNLOADS=never UV_NO_CACHE=1
COPY pyproject.toml uv.lock README.md LICENSE AUTHORS ATTRIBUTION.md TRADEMARKS.md ./
RUN uv sync --frozen --extra server --no-dev --no-install-project
COPY src/ ./src/
RUN uv sync --frozen --extra server --no-dev --no-editable

FROM base AS installed
LABEL org.opencontainers.image.authors="Ronny Fauth" \
      org.opencontainers.image.licenses="MPL-2.0" \
      org.opencontainers.image.source="https://github.com/gyllir/gjallarhorn"
COPY --from=build /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH"
USER 65532:65532
ENTRYPOINT ["/app/.venv/bin/gjallarhorn"]
CMD ["control", "--help"]

FROM installed AS demo
COPY scripts/__init__.py scripts/demo.py scripts/console_demo.py scripts/compose_demo.py ./scripts/
COPY examples/team-b.toml examples/status.json ./examples/
ENTRYPOINT ["/app/.venv/bin/python", "-m", "scripts.compose_demo"]
CMD []

# The default image contains no demo fixtures or listeners.
FROM installed AS runtime
