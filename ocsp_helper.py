#!/usr/bin/env python3
"""
ocsp_helper.py — Squid External ACL Helper
역할: TLS 핸드셰이크 완료 후 HTTP 요청 전달 전에
      백엔드(Nginx) server.crt 를 CA 에 OCSP 로 검증.

OCSP/CRL 요청 방식은 cert_scripts/verify_cert.sh 와 동일:
  OCSP: openssl ocsp -issuer ca.crt -cert server.crt \
            -url http://CA_HOST:CA_PORT/pki/ocsp -resp_text -noverify -timeout 10
  CRL : curl http://CA_HOST:CA_PORT/pki/crl -o crl.der
        openssl crl -inform DER -in crl.der -out crl.pem

Squid external ACL 프로토콜 (concurrency=1):
  stdin  ← "<channel_id> <key>\n"
  stdout → "<channel_id> OK\n" | "<channel_id> ERR\n"
  결과 캐시: Squid ttl=3600(OK) / negative_ttl=60(ERR)
"""

import sys
import os
import re
import time
import subprocess
import tempfile

SHORE_HOST = os.environ.get("SHORE_HOST", "localhost")
SHORE_PORT = os.environ.get("SHORE_PORT", "29090")
CA_HOST    = os.environ.get("CA_HOST", "192.168.50.25")
CA_PORT    = os.environ.get("CA_PORT", "8080")
CERT_DIR   = "/etc/squid/certs"
TMP_DIR    = "/tmp/ocsp_helper"
OCSP_URL   = f"http://{CA_HOST}:{CA_PORT}/pki/ocsp"
CRL_URL    = f"http://{CA_HOST}:{CA_PORT}/pki/crl"

# ── 인메모리 캐시 (Squid ttl 과 별개로 Python 레벨 캐시) ──────
# { serial_hex: {"status": str, "expires_at": float} }
_cache: dict = {}

os.makedirs(TMP_DIR, exist_ok=True)


def log(msg: str) -> None:
    print(f"[ocsp_helper] {msg}", file=sys.stderr, flush=True)


def run(cmd: str, timeout: int = 15) -> tuple[str, int]:
    """셸 명령 실행 → (stdout, returncode)"""
    try:
        r = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return r.stdout, r.returncode
    except subprocess.TimeoutExpired:
        log(f"timeout: {cmd[:80]}")
        return "", 1
    except Exception as e:
        log(f"run error: {e}")
        return "", 1


# ── 1. server.crt 추출 ────────────────────────────────────────
def fetch_server_cert() -> str | None:
    """
    openssl s_client 로 백엔드 Nginx 에 연결해 server.crt PEM 추출.
    mTLS: client.crt + client.key 로 접속 (HAProxy ocsp_check.lua 와 동일 방식).
    """
    out_file = f"{TMP_DIR}/server_peer.crt"
    cmd = (
        f'echo "Q" | openssl s_client'
        f' -connect {SHORE_HOST}:{SHORE_PORT}'
        f' -cert {CERT_DIR}/client.crt'
        f' -key  {CERT_DIR}/client.key'
        f' -CAfile {CERT_DIR}/ca.crt'
        f' 2>/dev/null'
        f' | sed -n "/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p"'
        f' > {out_file}'
    )
    os.system(cmd)
    if not os.path.exists(out_file) or os.path.getsize(out_file) == 0:
        return None
    return out_file


def extract_serial(cert_file: str) -> str | None:
    """인증서 파일에서 serial 추출 (대문자)"""
    out, _ = run(f"openssl x509 -noout -serial -in {cert_file}")
    m = re.search(r"serial=([0-9A-Fa-f]+)", out)
    return m.group(1).upper() if m else None


# ── 2. OCSP 검증 (verify_cert.sh [2/2] 와 동일 방식) ──────────
def check_ocsp(cert_file: str, serial: str) -> tuple[str, float]:
    """
    openssl ocsp -issuer ca.crt -cert server.crt
                 -url http://CA/pki/ocsp -resp_text -noverify -timeout 10
    반환: ("GOOD"|"REVOKED"|"UNKNOWN"|"ERROR", expires_at)
    """
    resp_file = f"{TMP_DIR}/ocsp_{serial}.txt"
    cmd = (
        f"openssl ocsp"
        f" -issuer {CERT_DIR}/ca.crt"
        f" -cert {cert_file}"
        f" -url {OCSP_URL}"
        f" -resp_text"
        f" -noverify"
        f" -timeout 10"
        f" -out {resp_file}"
        f" 2>&1"
    )
    os.system(cmd)

    if not os.path.exists(resp_file) or os.path.getsize(resp_file) == 0:
        return "ERROR", time.time() + 3600

    content = open(resp_file).read()
    if "OCSP Response Status: successful" not in content:
        log(f"OCSP 응답 이상: {content[:120].strip()}")
        return "ERROR", time.time() + 3600

    # nextUpdate 파싱 → 캐시 만료 시각
    expires_at = time.time() + 3600
    m = re.search(r"Next Update:\s*(.+)", content)
    if m:
        try:
            from datetime import datetime, timezone
            dt = datetime.strptime(
                m.group(1).strip(), "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)
            expires_at = dt.timestamp()
        except Exception:
            pass

    if "Cert Status: good" in content:
        return "GOOD", expires_at
    if "Cert Status: revoked" in content:
        # 폐기 상세 로그
        revoke_time = ""
        mt = re.search(r"Revocation Time:\s*(.+)", content)
        if mt:
            revoke_time = mt.group(1).strip()
        log(f"OCSP REVOKED serial={serial} revocation_time={revoke_time}")
        return "REVOKED", expires_at
    return "UNKNOWN", expires_at


# ── 3. CRL 폴백 (verify_cert.sh [1/2] 와 동일 방식) ──────────
def check_crl(serial: str) -> str:
    """
    curl http://CA/pki/crl → DER 다운로드
    openssl crl -inform DER -in crl.der -out crl.pem
    serial 탐색 → "REVOKED" | "GOOD" | "ERROR"
    """
    crl_der = f"{TMP_DIR}/crl.der"
    crl_pem = f"{TMP_DIR}/crl.pem"

    _, rc = run(f"curl -sf --max-time 10 -o {crl_der} {CRL_URL}")
    if rc != 0:
        log(f"CRL 다운로드 실패 (url={CRL_URL})")
        return "ERROR"

    _, rc = run(f"openssl crl -inform DER -in {crl_der} -out {crl_pem} 2>/dev/null")
    if rc != 0:
        log("CRL DER→PEM 변환 실패")
        return "ERROR"

    out, _ = run(f"openssl crl -noout -text -in {crl_pem} 2>/dev/null")
    serial_upper = serial.upper()
    for line in out.splitlines():
        if "Serial Number" in line and serial_upper in line.upper():
            return "REVOKED"
    return "GOOD"


# ── 4. 통합 검증 로직 ─────────────────────────────────────────
def verify() -> str:
    """
    server.crt 취득 → OCSP 검증 (verify_cert.sh 방식)
    → CRL 폴백 → "OK" | "ERR" 반환
    """
    cert_file = fetch_server_cert()
    if not cert_file:
        log("server.crt 추출 실패 → Soft fail (OK)")
        return "OK"

    serial = extract_serial(cert_file)
    if not serial:
        log("serial 추출 실패 → Soft fail (OK)")
        return "OK"

    # Python 레벨 캐시 확인
    cached = _cache.get(serial)
    if cached and cached["expires_at"] > time.time():
        status = cached["status"]
        log(f"캐시 적중 serial={serial} status={status}")
        return "ERR" if status == "REVOKED" else "OK"

    # OCSP 검증 (verify_cert.sh [2/2])
    status, expires_at = check_ocsp(cert_file, serial)

    if status == "ERROR":
        # OCSP 미응답 → CRL 폴백 (verify_cert.sh [1/2])
        log(f"OCSP 미응답 → CRL 폴백 serial={serial}")
        status = check_crl(serial)
        expires_at = time.time() + 3600

    # 캐시 저장
    _cache[serial] = {"status": status, "expires_at": expires_at}

    if status == "REVOKED":
        log(f"REVOKED serial={serial} → Hard fail (ERR)")
        return "ERR"
    if status in ("ERROR", "UNKNOWN"):
        log(f"status={status} serial={serial} → Soft fail (OK)")
        return "OK"

    log(f"GOOD serial={serial}")
    return "OK"


# ── Squid External ACL Helper 메인 루프 ───────────────────────
log(f"시작 — backend={SHORE_HOST}:{SHORE_PORT} ocsp={OCSP_URL} crl={CRL_URL}")
log("Squid external ACL helper (concurrency=1) 대기 중...")

for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue

    # concurrency=1: "<channel_id> <rest>"
    parts = line.split(None, 1)
    try:
        channel_id = int(parts[0])
        result = verify()
        print(f"{channel_id} {result}", flush=True)
    except (ValueError, IndexError):
        # concurrency=0 fallback (channel_id 없음)
        result = verify()
        print(result, flush=True)
