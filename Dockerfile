# Pin Python version to keep the sklearn 1.10 wheels and pinned deps reproducible
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PHISHGUARD_LOG_FORMAT=json

WORKDIR /app

# Install dependencies first for better layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App code
COPY app.py main.py ./
COPY NetworkSecurity ./NetworkSecurity
COPY static ./static
COPY templates ./templates
COPY data_schema ./data_schema

# Pre-trained model bundle (train locally first: python main.py)
COPY final_model ./final_model

# Non-root user
RUN useradd -m appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" || exit 1

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
