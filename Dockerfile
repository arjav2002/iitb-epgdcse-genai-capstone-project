# Optional container image. The local `capstone` command is still the default way to run.
# Build on a network that allows PyPI; dependencies come from the committed uv.lock.
FROM ghcr.io/astral-sh/uv:0.13.7 AS uv

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app
COPY --from=uv /uv /usr/local/bin/uv

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY src ./src
COPY configs ./configs
COPY prompts ./prompts
COPY migrations ./migrations
COPY alembic.ini ./
RUN uv sync --frozen --no-dev && rm /usr/local/bin/uv

RUN useradd --create-home --uid 10001 capstone && mkdir /output && chown capstone /output
USER capstone

ENTRYPOINT ["capstone"]
CMD ["--help"]
