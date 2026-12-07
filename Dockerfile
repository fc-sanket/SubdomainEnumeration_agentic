FROM golang:1.27-bookworm AS gotools
ENV GOBIN=/tools GOTOOLCHAIN=auto
RUN mkdir -p /tools \
 && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
 && go install github.com/tomnomnom/assetfinder@latest \
 && go install github.com/projectdiscovery/katana/cmd/katana@latest \
 && go install github.com/d3mondev/puredns/v2@latest

FROM debian:bookworm-slim AS massdns
RUN apt-get update \
 && apt-get install -y --no-install-recommends git build-essential ca-certificates \
 && git clone --depth 1 https://github.com/blechschmidt/massdns.git /src \
 && make -C /src \
 && cp /src/bin/massdns /usr/local/bin/massdns \
 && rm -rf /src /var/lib/apt/lists/*

FROM python:3.12-slim-bookworm
ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/usr/local/bin:/root/go/bin:/root/.local/bin:${PATH}"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates dnsutils gcc \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt ./
RUN pip install -r requirements.txt
COPY --from=gotools /tools/ /usr/local/bin/
COPY --from=massdns /usr/local/bin/massdns /usr/local/bin/massdns
COPY . /app
ENTRYPOINT ["/app/entrypoint.sh"]
