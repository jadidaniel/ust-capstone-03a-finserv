FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin appuser
COPY app ./app
COPY ui ./ui
COPY data ./data
COPY policies ./policies
COPY scripts ./scripts
COPY .mcp.json ./.mcp.json
RUN mkdir -p /srv/logs && chown -R appuser:appuser /srv/logs
USER appuser

HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/healthz', timeout=2)" || exit 1

EXPOSE 8000 8501
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
