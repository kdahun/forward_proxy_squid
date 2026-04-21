#!/bin/sh
# entrypoint.sh — Squid Forward Proxy
# HAProxy forword_proxy/entrypoint.sh 를 Squid 용으로 수정:
#   - client.pem 합본 생성 제거 (Squid 는 crt/key 분리 사용)
#   - haproxy.cfg 생성 → squid.conf 생성으로 교체
#   - exec haproxy → exec squid 로 교체
set -e

CERT_DIR="/etc/squid/certs"
CA_URL="${CA_URL:-http://192.168.50.25:8080/api/admin/proxy-cert}"
CA_HOST="${CA_HOST:-192.168.50.25}"
CA_PORT="${CA_PORT:-8080}"
SHORE_HOST="${SHORE_HOST:-localhost}"
SHORE_PORT="${SHORE_PORT:-29090}"

echo "[entrypoint] SHORE_HOST=${SHORE_HOST}, SHORE_PORT=${SHORE_PORT}"
echo "[entrypoint] CA_URL=${CA_URL}"

# ── client.key 생성 (없을 때만, EC secp256r1 — CA key-curve 일치) ──
if [ ! -f "$CERT_DIR/client.key" ]; then
    echo "[entrypoint] client.key 없음 → EC secp256r1 키 생성"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
      -out "$CERT_DIR/client.key"
    echo "[entrypoint] client.key 생성 완료"
    # key 교체 시 기존 crt/csr 무효화
    rm -f "$CERT_DIR/client.crt" "$CERT_DIR/client.csr"
fi

# ── client.crt 발급 (없거나 빈 파일이면) ─────────────────────
if [ ! -s "$CERT_DIR/client.crt" ] || ! openssl x509 -noout -in "$CERT_DIR/client.crt" 2>/dev/null; then
    echo "[entrypoint] client.crt 없음/무효 → CSR 생성 후 CA 요청"

    openssl req -new \
      -key "$CERT_DIR/client.key" \
      -subj "/CN=Shore Gateway Forward Proxy/O=KRINS/C=KR" \
      -out "$CERT_DIR/client.csr"

    PAYLOAD=$(python3 -c "
import json
csr = open('$CERT_DIR/client.csr').read()
print(json.dumps({
    'certType':     'FORWARD_PROXY',
    'csr':          csr,
    'subjectCn':    'Shore Gateway Forward Proxy',
    'organization': 'KRINS',
    'country':      'KR',
    'uris':         ['urn:mrn:mcp:device:krins:shore-gw-fwd']
}))
")

    HTTP_CODE=$(curl -s -o /tmp/ca_response.json -w "%{http_code}" -X POST "$CA_URL" \
      -u "admin:admin1234" \
      -H "Content-Type: application/json" \
      -d "$PAYLOAD") || { echo "[entrypoint][ERROR] curl 실패 (CA 서버 연결 불가: $CA_URL)"; exit 1; }

    echo "[entrypoint] CA 응답 HTTP=${HTTP_CODE}"
    if [ "$HTTP_CODE" != "200" ]; then
        echo "[entrypoint][ERROR] CA 서버 오류 응답 (HTTP ${HTTP_CODE}): $(cat /tmp/ca_response.json)"
        exit 1
    fi

    python3 -c "
import json, sys
try:
    body = json.load(open('/tmp/ca_response.json'))
except Exception as e:
    print('[entrypoint][ERROR] CA 응답 JSON 파싱 실패:', e)
    sys.exit(1)
if not body.get('success'):
    print('[entrypoint][ERROR] 인증서 발급 실패:', body.get('message'))
    sys.exit(1)
pem = body['data']['certificatePem']
with open('$CERT_DIR/client.crt', 'w') as f:
    f.write(pem)
print('[entrypoint] client.crt 발급 완료 serial:', body['data'].get('serialNumber','?'))
"
else
    echo "[entrypoint] client.crt 존재 → CA 요청 생략"
fi

# ── squid.conf 생성 (템플릿 환경변수 치환) ───────────────────
sed \
  -e "s|\${SHORE_HOST}|${SHORE_HOST}|g" \
  -e "s|\${SHORE_PORT}|${SHORE_PORT}|g" \
  -e "s|\${CA_HOST}|${CA_HOST}|g" \
  -e "s|\${CA_PORT}|${CA_PORT}|g" \
  /etc/squid/squid.conf.tmpl \
  > /etc/squid/squid.conf
echo "[entrypoint] squid.conf 생성 완료"

# ── cert_watch.sh 백그라운드 시작 ────────────────────────────
# - 기동 시 CA 에서 CRL 1회 다운로드
# - 24시간마다 인증서 만료 체크 → 7일 이내 자동 재발급
chmod +x /cert_watch.sh
CA_HOST="${CA_HOST}" CA_PORT="${CA_PORT}" CA_URL="${CA_URL}" /cert_watch.sh &
echo "[entrypoint] cert_watch.sh 시작 (PID=$!)"

# ── cert 파일을 /tmp 에 복사 후 nobody 소유로 설정 ────────────
# Windows bind mount 에서 chmod/chown 이 원본에 반영 안 될 수 있으므로
# container 내부 tmpfs 에 복사해서 권한 보장
mkdir -p /tmp/squid_certs
cp "$CERT_DIR/client.crt" /tmp/squid_certs/client.crt
cp "$CERT_DIR/client.key" /tmp/squid_certs/client.key
cp "$CERT_DIR/ca.crt"     /tmp/squid_certs/ca.crt
chown nobody:nogroup /tmp/squid_certs/client.crt \
                     /tmp/squid_certs/client.key \
                     /tmp/squid_certs/ca.crt
chmod 400 /tmp/squid_certs/client.key
chmod 444 /tmp/squid_certs/client.crt /tmp/squid_certs/ca.crt

# ── /dev/stdout, /dev/stderr 를 nobody 가 쓸 수 있도록 권한 개방 ──
chmod o+w /dev/stdout /dev/stderr 2>/dev/null || true

# ── Squid 기동 ────────────────────────────────────────────────
# -N : 데몬 모드 비활성화 (포그라운드 실행, Docker 표준)
# -f : 설정 파일 경로 지정
exec squid -N -f /etc/squid/squid.conf "$@"
