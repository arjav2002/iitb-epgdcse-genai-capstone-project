FROM python:3.13-slim
COPY --from=ghcr.io/astral-sh/uv:0.13.7 /uv /bin/uv
WORKDIR /app
ENV PATH="/app/.venv/bin:$PATH"
COPY pyproject.toml uv.lock ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable
COPY configs ./configs
COPY prompts ./prompts
COPY alembic.ini ./
COPY migrations ./migrations
CMD ["capstone", "serve", "--host", "0.0.0.0"]
