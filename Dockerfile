FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# run as an unprivileged user
RUN useradd --create-home appuser && chown -R appuser /app
USER appuser

# the host provides PORT; TRIPWIRE_TRUST_PROXY=1 because the host's proxy sets X-Forwarded-For
ENV TRIPWIRE_TRUST_PROXY=1
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
