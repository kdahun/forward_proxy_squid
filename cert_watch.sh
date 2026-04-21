#!/bin/sh
# cert_watch.sh — Forward Proxy (Squid)
# HAProxy forword_proxy/cert_watch.sh 를 Squid 용으로 수정:
#   - client.pem 합본 재생성 제거 (Squid 는 crt/key 분리)
#   - HAProxy reload(kill -USR2 1) → squid -k reconfigure 로 교체
# 역할:
#   1. 기동 시 CA 에서 CRL 1회 다운로드 (ocsp_helper.py CRL 폴백용)
#   2. 24시간마다 client.crt 만료일 체크 → 7일 이내면 자동 재발급

set -e

CERT_DIR="/etc/squid/certs"
CA_HOST="${CA_HOST:-192.168.50.25}"
CA_PORT="${CA_PORT:-8080}"
CA_URL="${CA_URL:-http://${CA_HOST}:${CA_PORT}/api/admin/proxy-cert}"
CA_CRL_URL="http://${CA_HOST}:${CA_PORT}/pki/crl"
RENEW_DAYS=7
CHECK_INTERVAL=86400   # 24시간

log_info()  { echo "[cert_watch][INFO]  $1"; }
log_warn()  { echo "[cert_watch][WARN]  $1"; }
log_error() { echo "[cert_watch][ERROR] $1"; }

# ── CRL 다운로드 (verify_cert.sh [1/2] 와 동일 방식) ──────────
download_crl() {
    log_info "CRL 다운로드: ${CA_CRL_URL}"
    if curl -sf --max-time 15 -o "${CERT_DIR}/crl.der" "${CA_CRL_URL}"; then
        if openssl crl -inform DER -in "${CERT_DIR}/crl.der" \
                       -out "${CERT_DIR}/crl.pem" 2>/dev/null; then
            REVOKED_COUNT=$(openssl crl -noout -text -in "${CERT_DIR}/crl.pem" 2>/dev/null \
                | grep -c "Serial Number" || true)
            log_info "CRL 다운로드 완료 — 폐기 인증서 수: ${REVOKED_COUNT}"
        else
            log_warn "CRL DER→PEM 변환 실패"
        fi
    else
        log_warn "CRL 다운로드 실패 (URL: ${CA_CRL_URL})"
    fi
}

# ── 만료까지 남은 일수 ────────────────────────────────────────
days_until_expiry() {
    local cert_file="$1"
    local end_date
    end_date=$(openssl x509 -noout -enddate -in "$cert_file" 2>/dev/null \
               | sed 's/notAfter=//')
    [ -z "$end_date" ] && echo "-1" && return

    python3 -c "
import sys
from datetime import datetime, timezone
try:
    end = datetime.strptime('${end_date}', '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    print(max(0, (end - now).days))
except Exception:
    print(-1)
" 2>/dev/null || echo "-1"
}

# ── 인증서 재발급 ─────────────────────────────────────────────
renew_cert() {
    log_warn "인증서 만료 임박 — CA 에 재발급 요청 (${CA_URL})"

    openssl req -new \
      -key  "${CERT_DIR}/client.key" \
      -subj "/CN=Shore Gateway Forward Proxy/O=KRINS/C=KR" \
      -out  "${CERT_DIR}/client.csr"

    PAYLOAD=$(python3 -c "
import json
csr = open('${CERT_DIR}/client.csr').read()
print(json.dumps({
    'certType':     'FORWARD_PROXY',
    'csr':          csr,
    'subjectCn':    'Shore Gateway Forward Proxy',
    'organization': 'KRINS',
    'country':      'KR',
    'uris':         ['urn:mrn:mcp:device:krins:shore-gw-fwd']
}))
")

    HTTP_CODE=$(curl -s -o /tmp/ca_renew_response.json -w "%{http_code}" -X POST "${CA_URL}" \
      -u "admin:admin1234" \
      -H "Content-Type: application/json" \
      -d "$PAYLOAD") || { log_error "CA 서버 연결 실패 (${CA_URL}) — 재발급 실패"; return 1; }

    log_info "CA 응답 HTTP=${HTTP_CODE}"
    if [ "$HTTP_CODE" != "200" ]; then
        log_error "CA 서버 오류 응답 (HTTP ${HTTP_CODE}): $(cat /tmp/ca_renew_response.json)"
        return 1
    fi

    python3 -c "
import json, sys
try:
    body = json.load(open('/tmp/ca_renew_response.json'))
except Exception as e:
    print('[cert_watch][ERROR] CA 응답 JSON 파싱 실패:', e)
    sys.exit(1)
if not body.get('success'):
    print('[cert_watch][ERROR] 재발급 실패:', body.get('message'))
    sys.exit(1)
pem = body['data']['certificatePem']
with open('${CERT_DIR}/client.crt', 'w') as f:
    f.write(pem)
exp = body['data'].get('notAfter', '(unknown)')
print('[cert_watch][INFO]  재발급 완료 — 새 만료일:', exp)
" || return 1

    # Squid graceful reload (HAProxy kill -USR2 1 에서 교체)
    if squid -k reconfigure 2>/dev/null; then
        log_info "Squid reconfigure 완료"
    else
        log_warn "Squid reconfigure 실패 — 수동으로 컨테이너 재시작 필요"
    fi
}

# ════════════════════════════════════════════════════════════
# 기동 시: CRL 1회 다운로드
# ════════════════════════════════════════════════════════════
download_crl

# ════════════════════════════════════════════════════════════
# 주기 루프: 24시간마다 만료 체크
# ════════════════════════════════════════════════════════════
while true; do
    sleep ${CHECK_INTERVAL}

    CERT_FILE="${CERT_DIR}/client.crt"
    if [ ! -f "$CERT_FILE" ]; then
        log_warn "client.crt 없음 — 체크 생략"
        continue
    fi

    END_DATE=$(openssl x509 -noout -enddate -in "$CERT_FILE" 2>/dev/null \
               | sed 's/notAfter=//')
    log_info "만료 체크 — 만료일: ${END_DATE}"

    REMAINING=$(days_until_expiry "$CERT_FILE")

    if [ "$REMAINING" -lt 0 ]; then
        log_error "만료일 파싱 실패"
    elif [ "$REMAINING" -le "$RENEW_DAYS" ]; then
        log_warn "인증서 만료 임박: ${REMAINING}일 남음 — 재발급 시도"
        renew_cert || log_error "재발급 실패 — 다음 주기에 재시도"
    else
        log_info "인증서 유효: ${REMAINING}일 남음"
    fi
done
