#!/usr/bin/env bash
# ==============================================================================
# 01_setup_vulnerable_lab.sh
# 목적: WSL2 Ubuntu 실습 환경에서 취약 상태(Before)를 안전하게 재현합니다.
# 원본 설정 파일은 /tmp/kisa_lab_backup 에 백업됩니다.
# 사용법: sudo bash 01_setup_vulnerable_lab.sh
# ==============================================================================

set -euo pipefail

if [[ "$EUID" -ne 0 ]]; then
  echo "[오류] sudo 권한으로 실행해 주세요: sudo bash 01_setup_vulnerable_lab.sh"
  exit 1
fi

BACKUP_DIR="/tmp/kisa_lab_backup"
mkdir -p "$BACKUP_DIR"

echo "[1/3] 기존 설정 파일 백업 중 -> ${BACKUP_DIR}"
for f in /etc/ssh/sshd_config /etc/security/pwquality.conf /etc/security/faillock.conf /etc/hosts.deny /etc/login.defs /etc/profile; do
  if [[ -f "$f" ]]; then
    cp -a "$f" "${BACKUP_DIR}/$(basename "$f").bak"
  fi
done

echo "[2/3] 실습용 취약 설정(Before) 구성 중..."
# U-01 취약 재현: PermitRootLogin yes
mkdir -p /etc/ssh
if [[ ! -f /etc/ssh/sshd_config ]]; then
  echo "PermitRootLogin yes" > /etc/ssh/sshd_config
else
  sed -i '/^[[:space:]]*PermitRootLogin/d' /etc/ssh/sshd_config
  echo "PermitRootLogin yes" >> /etc/ssh/sshd_config
fi

# U-08, U-09 취약 재현: /etc/shadow(640), /etc/hosts(644)
chmod 640 /etc/shadow || true
chmod 644 /etc/hosts || true

# U-18 취약 재현: /etc/hosts.deny 주석 처리
if [[ -f /etc/hosts.deny ]]; then
  sed -i 's/^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL/#ALL: ALL/Ig' /etc/hosts.deny
fi

# U-47 취약 재현: PASS_MAX_DAYS 99999
if [[ -f /etc/login.defs ]]; then
  sed -i 's/^[[:space:]]*PASS_MAX_DAYS.*/PASS_MAX_DAYS\t99999/' /etc/login.defs
fi

echo "[3/3] 취약 테스트 환경 구성 완료!"
echo "다음 명령으로 Before 진단을 실행하세요:"
echo "  sudo bash kisa_linux_audit.sh before"
