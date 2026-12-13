FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NETWATCH_HOST=0.0.0.0 \
    NETWATCH_PORT=5000

# System networking tools needed by Scapy, ARP/ping, and traceroute
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap0.8 \
    iputils-ping \
    iproute2 \
    net-tools \
    traceroute \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

COPY netwatch/ ./netwatch/
COPY web/ ./web/
COPY run_web.py README.md ./
RUN pip install --no-cache-dir --no-deps .

EXPOSE 5000

CMD ["python", "run_web.py", "--host", "0.0.0.0", "--port", "5000", "--no-browser"]
