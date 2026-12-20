FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd -m -u 10001 aegis
WORKDIR /app
COPY pyproject.toml ./
COPY aegis ./aegis
RUN pip install --no-cache-dir ".[postgres]"
USER aegis
EXPOSE 8080
# AEGIS_TOKEN must be set at runtime (see docker-compose.yml)
CMD ["aegis", "serve", "--host", "0.0.0.0", "--port", "8080"]
