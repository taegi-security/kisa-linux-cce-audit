#!/usr/bin/env bash
# ==============================================================================
# 02_harden_linux.sh
# 목적: KISA 주요정보통신기반시설 기준에 맞춰 취약 항목을 자동 조치(Hardening)합니다.
# 사용법: sudo bash 02_harden_linux.sh
# ==============================================================================

set -euo pipefail

if [[ "$EUID" -ne 0 ]]; then
  echo "[오류] sudo 권한으로 실행해 주세요: sudo bash 02_harden_linux.sh"
  exit 1
fi

echo "[시작] KISA 기준 Linux 보안 조치(Hardening) 적용 중..."

# U-01: root 원격 접속 제한
mkdir -p /etc/ssh
touch /etc/ssh/sshd_config
sed -i '/^[[:space:]]*PermitRootLogin/d' /etc/ssh/sshd_config
echo "PermitRootLogin no" >> /etc/ssh/sshd_config

# U-02: 패스워드 복잡성 설정
mkdir -p /etc/security
cat << 'EOF' > /etc/security/pwquality.conf
# KISA U-02 패스워드 복잡성 기준 적용
minlen = 8
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
EOF

# U-03: 계정 잠금 임계값 설정
cat << 'EOF' > /etc/security/faillock.conf
# KISA U-03 로그인 실패 잠금 임계값 적용
deny = 5
unlock_time = 600
EOF

# U-07 ~ U-12: 주요 시스템 파일 소유자 및 권한 조치
chown root /etc/passwd && chmod 644 /etc/passwd
[[ -f /etc/shadow ]] && chown root /etc/shadow && chmod 400 /etc/shadow
[[ -f /etc/hosts ]] && chown root /etc/hosts && chmod 600 /etc/hosts
[[ -f /etc/rsyslog.conf ]] && chown root /etc/rsyslog.conf && chmod 640 /etc/rsyslog.conf
[[ -f /etc/services ]] && chown root /etc/services && chmod 644 /etc/services

# U-18: 접속 IP 및 포트 제한
touch /etc/hosts.deny /etc/hosts.allow
if ! grep -qiE '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL' /etc/hosts.deny; then
  echo "ALL: ALL" >> /etc/hosts.deny
fi

# U-46, U-47, U-56: login.defs 및 profile 정책 조치
if [[ -f /etc/login.defs ]]; then
  if grep -qE '^[[:space:]]*PASS_MIN_LEN' /etc/login.defs; then
    sed -i 's/^[[:space:]]*PASS_MIN_LEN.*/PASS_MIN_LEN\t8/' /etc/login.defs
  else
    echo -e "PASS_MIN_LEN\t8" >> /etc/login.defs
  fi
  if grep -qE '^[[:space:]]*PASS_MAX_DAYS' /etc/login.defs; then
    sed -i 's/^[[:space:]]*PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/' /etc/login.defs
  else
    echo -e "PASS_MAX_DAYS\t90" >> /etc/login.defs
  fi
  if grep -qE '^[[:space:]]*UMASK' /etc/login.defs; then
    sed -i 's/^[[:space:]]*UMASK.*/UMASK\t\t022/' /etc/login.defs
  else
    echo -e "UMASK\t\t022" >> /etc/login.defs
  fi
fi

if [[ -f /etc/profile ]] && ! grep -qiE '^[[:space:]]*umask[[:space:]]+022' /etc/profile; then
  echo "umask 022" >> /etc/profile
fi

echo "[완료] 보안 조치(Hardening) 적용이 완료되었습니다."
echo "다음 명령으로 After 재진단을 실행해 개선 결과를 확인하세요:"
echo "  sudo bash kisa_linux_audit.sh after"
