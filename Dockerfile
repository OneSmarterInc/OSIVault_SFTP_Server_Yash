# ==============================================================================
# OSI Secure SFTP Vault — Enterprise Dockerfile
# Carrier-Grade, Zero-Trust Architecture Container
# ==============================================================================
FROM python:3.11-slim

LABEL maintainer="OSI Vault Security System"
LABEL description="Enterprise Carrier-Grade Zero-Trust SFTP Server Gateway"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OSI_HOST=0.0.0.0 \
    OSI_SFTP_PORT=2222 \
    OSI_WEB_PORT=8081 \
    OSI_STORAGE_DIR=/app/storage

WORKDIR /app

# Install minimal runtime tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Python requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application codebase
COPY . .

# Ensure storage directories exist
RUN mkdir -p /app/storage/keys /app/storage/vault

# Expose SFTP (2222) and Web Gateway (8081)
EXPOSE 2222 8081

# Container Health Telemetry Probe
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -f http://localhost:8081/healthz || exit 1

# Start Server Daemon
CMD ["python", "run_server.py"]
