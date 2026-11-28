# RIX MTProxy Manager — single Railway service (panel + API + policy daemon + engine).
# Building the C engine here makes the toolchain deterministic: Debian packages
# put OpenSSL/zlib headers in standard include paths, so the original
# "openssl/evp.h: No such file or directory" failure cannot happen at boot.
FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MTPROXY_BIN=/opt/mtproxy/bin/mtproto-proxy \
    MTPROXY_SRC=/opt/mtproxy/src \
    MTPROXY_DATA_DIR=/app/data/mtproxy

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential \
      libssl-dev \
      zlib1g-dev \
      git \
      ca-certificates \
      curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt install_mtproxy.sh ./
RUN pip install --no-cache-dir -r requirements.txt

# Compile once during image build; a container restart only checks file existence.
RUN sh install_mtproxy.sh
COPY . .

EXPOSE 8080
CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
