FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PIP_BREAK_SYSTEM_PACKAGES=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    tshark \
    tcpdump \
    iproute2 \
    procps \
    lsof \
    net-tools \
    iptables \
    iputils-ping \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt pyproject.toml ./
RUN pip3 install --no-cache-dir -r requirements.txt

COPY cesm ./cesm
COPY scripts ./scripts
COPY samples ./samples
RUN chmod +x scripts/*.sh

RUN pip3 install --no-cache-dir -e .

EXPOSE 8000

CMD ["python3", "-m", "cesm.cli", "server", "--host", "0.0.0.0", "--port", "8000"]
