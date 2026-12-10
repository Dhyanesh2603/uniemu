# Multi-stage production build for Universal Emulator (Zero-AI Deterministic Edition)
FROM node:22-alpine AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim AS runtime
WORKDIR /app/backend

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY backend/pyproject.toml ./
COPY backend/app ./app
COPY backend/fixtures ./fixtures
RUN pip install --no-cache-dir .

COPY --from=frontend-builder /app/frontend/dist /app/frontend/dist

RUN useradd -m -u 1000 ueuser && chown -R ueuser:ueuser /app
USER ueuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')"

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
