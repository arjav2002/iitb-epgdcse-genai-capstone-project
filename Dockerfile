# The API image. Build on a network that allows PyPI.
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

COPY pyproject.toml ./
RUN uv sync --no-dev --no-install-project

COPY src ./src
COPY configs ./configs
RUN uv sync --no-dev && rm /usr/local/bin/uv

RUN useradd --create-home --uid 10001 capstone && mkdir /app/artifacts && chown capstone /app/artifacts
USER capstone

EXPOSE 8000
ENTRYPOINT ["capstone"]
CMD ["serve", "--host", "0.0.0.0"]
