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
    PYTHONUNBUFFERED=1 \
    UE_FRONTEND_DIST=/app/frontend/dist \
    UE_DATA_DIR=/app/backend/data \
    UE_FIXTURES_DIR=/app/backend/fixtures

COPY backend/pyproject.toml ./
COPY backend/app ./app
COPY backend/fixtures ./fixtures
RUN pip install --no-cache-dir -e .

COPY --from=frontend-builder /app/frontend/dist /app/frontend/dist

RUN mkdir -p /app/backend/data && useradd -m -u 1000 ueuser && chown -R ueuser:ueuser /app
USER ueuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import json, sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3); sys.exit(0 if r.status == 200 and json.loads(r.read()).get('status') == 'ok' else 1)"

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
