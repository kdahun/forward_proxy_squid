FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# squid-openssl: OpenSSL 포함 빌드 (ssl cache_peer 옵션 필수)
RUN apt-get update && apt-get install -y --no-install-recommends \
    squid-openssl \
    openssl \
    curl \
    python3 \
    python3-cryptography \
    && rm -rf /var/lib/apt/lists/*

# Squid 설정 템플릿 및 OCSP helper 복사
COPY squid.conf.tmpl   /etc/squid/squid.conf.tmpl
COPY ocsp_helper.py    /etc/squid/ocsp_helper.py

# 스크립트 복사
COPY entrypoint.sh     /entrypoint.sh
COPY cert_watch.sh     /cert_watch.sh
# CRLF → LF 안전장치 (Windows 편집 환경 대응)
RUN sed -i 's/\r//' /entrypoint.sh /cert_watch.sh /etc/squid/ocsp_helper.py \
    && chmod +x /entrypoint.sh /cert_watch.sh /etc/squid/ocsp_helper.py

# HTTP 프록시 포트
EXPOSE 28080

ENTRYPOINT ["/entrypoint.sh"]
