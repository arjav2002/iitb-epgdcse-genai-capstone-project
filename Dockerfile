FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .
COPY configs ./configs
COPY prompts ./prompts
COPY alembic.ini ./
COPY migrations ./migrations
CMD ["capstone", "serve", "--host", "0.0.0.0"]
