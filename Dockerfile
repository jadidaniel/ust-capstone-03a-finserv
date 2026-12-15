# AML/KYC Investigation Assistant. One image for dev and prod; the Compose files set the differences.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/tmp \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false \
    STREAMLIT_SERVER_HEADLESS=true

# Non-root user. /app/data and /app/logs are created owned by it, so named volumes mounted there are writable.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
 && mkdir -p /app/data /app/logs /app/data_seed \
 && chown -R app:app /app

WORKDIR /app

COPY requirements.txt requirements-cnn.txt ./
RUN pip install -r requirements.txt
# Optional face-embedding CNN (large). Build with: docker compose build --build-arg INSTALL_CNN=1
ARG INSTALL_CNN=0
RUN if [ "$INSTALL_CNN" = "1" ]; then pip install -r requirements-cnn.txt; fi

COPY --chown=app:app app ./app
COPY --chown=app:app ui ./ui
COPY --chown=app:app scripts ./scripts
# Synthetic sample data is baked in as a seed. It is copied into /app/data on first start (never overwritten).
COPY --chown=app:app data ./data_seed

USER app
EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=4).status==200 else 1)"

CMD ["sh", "-c", "cp -rn /app/data_seed/. /app/data/ && exec streamlit run ui/streamlit_app.py --server.port=8501 --server.address=0.0.0.0"]
