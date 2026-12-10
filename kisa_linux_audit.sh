#!/usr/bin/env bash
# ==============================================================================
# KISA 주요정보통신기반시설 기준 Linux(Ubuntu) CCE 취약점 자동 진단 스크립트
# 작성자: 남택진 (https://github.com/Taegi97)
# 점검 대상: KISA Unix/Linux 취약점 분석·평가 기준 핵심 15개 항목
# 출력 산출물: 터미널 요약, CSV 보고서, HTML 진단 보고서
# 사용법: sudo bash kisa_linux_audit.sh [before|after]
# ==============================================================================

set -u

PHASE="${1:-audit}"
TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
HOST_NAME="$(hostname)"
OS_INFO="$(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d'"' -f2 || uname -sr)"
OUT_DIR="./reports"
mkdir -p "$OUT_DIR"

CSV_FILE="${OUT_DIR}/kisa_audit_${PHASE}_${TIMESTAMP}.csv"
HTML_FILE="${OUT_DIR}/kisa_audit_${PHASE}_${TIMESTAMP}.html"

PASS_CNT=0
FAIL_CNT=0
MANUAL_CNT=0
TOTAL_CNT=0

# HTML 테이블 행 누적 변수
HTML_ROWS=""

# CSV 헤더 작성 (UTF-8 BOM 포함하여 Excel에서 한글 깨짐 방지)
printf '\xEF\xBB\xBF' > "$CSV_FILE"
echo "항목코드,분류,점검항목,위험도,진단결과,점검증적(현재설정),권고조치" >> "$CSV_FILE"

# HTML 특수문자 이스케이프 함수
escape_html() {
  local s="$1"
  s="${s//&/&amp;}"
  s="${s//</&lt;}"
  s="${s//>/&gt;}"
  s="${s//\"/&quot;}"
  echo "$s"
}

# CSV 필드 이스케이프 함수
escape_csv() {
  local s="$1"
  s="${s//\"/\"\"}"
  echo "\"$s\""
}

# 결과 기록 함수
record_result() {
  local code="$1"
  local category="$2"
  local title="$3"
  local severity="$4"
  local status="$5"   # 양호 | 취약 | 수동확인
  local evidence="$6"
  local remedy="$7"

  TOTAL_CNT=$((TOTAL_CNT + 1))
  local badge_class="badge-manual"
  local color_code="\033[33m"

  if [[ "$status" == "양호" ]]; then
    PASS_CNT=$((PASS_CNT + 1))
    badge_class="badge-pass"
    color_code="\033[32m"
  elif [[ "$status" == "취약" ]]; then
    FAIL_CNT=$((FAIL_CNT + 1))
    badge_class="badge-fail"
    color_code="\033[31m"
  else
    MANUAL_CNT=$((MANUAL_CNT + 1))
  fi

  # 터미널 출력
  printf "[%-4s] %-28s | 위험도: %-2s | 결과: ${color_code}%-4s\033[0m | %s\n" \
    "$code" "$title" "$severity" "$status" "$evidence"

  # CSV 출력
  printf "%s,%s,%s,%s,%s,%s,%s\n" \
    "$(escape_csv "$code")" \
    "$(escape_csv "$category")" \
    "$(escape_csv "$title")" \
    "$(escape_csv "$severity")" \
    "$(escape_csv "$status")" \
    "$(escape_csv "$evidence")" \
    "$(escape_csv "$remedy")" >> "$CSV_FILE"

  # HTML 행 누적
  HTML_ROWS+="<tr>
    <td><strong>$(escape_html "$code")</strong></td>
    <td>$(escape_html "$category")</td>
    <td>$(escape_html "$title")</td>
    <td><span class=\"sev sev-$(escape_html "$severity")\">$(escape_html "$severity")</span></td>
    <td><span class=\"badge ${badge_class}\">$(escape_html "$status")</span></td>
    <td class=\"mono\">$(escape_html "$evidence")</td>
    <td>$(escape_html "$remedy")</td>
  </tr>"
}

echo "=============================================================================="
echo " KISA Linux CCE 취약점 자동 진단 시작 (단계: ${PHASE})"
echo " 호스트: ${HOST_NAME} | OS: ${OS_INFO} | 일시: $(date '+%Y-%m-%d %H:%M:%S')"
echo "=============================================================================="

# ------------------------------------------------------------------------------
# U-01: root 계정 원격 접속 제한
# ------------------------------------------------------------------------------
check_u01() {
  local conf="/etc/ssh/sshd_config"
  if [[ ! -f "$conf" ]]; then
    record_result "U-01" "계정관리" "root 계정 원격 접속 제한" "상" "양호" \
      "sshd_config 미존재 (SSH 미설치)" "SSH 사용 시 PermitRootLogin no 설정"
    return
  fi
  local val
  val="$(grep -iE '^[[:space:]]*PermitRootLogin[[:space:]]+' "$conf" | tail -n1 | awk '{print $2}')"
  if [[ "${val,,}" == "no" ]]; then
    record_result "U-01" "계정관리" "root 계정 원격 접속 제한" "상" "양호" \
      "PermitRootLogin ${val}" "현재 설정 유지"
  else
    record_result "U-01" "계정관리" "root 계정 원격 접속 제한" "상" "취약" \
      "PermitRootLogin=${val:-미설정(기본값 허용 가능)}" "/etc/ssh/sshd_config에 PermitRootLogin no 설정 후 sshd 재시작"
  fi
}

# ------------------------------------------------------------------------------
# U-02: 패스워드 복잡성 설정
# ------------------------------------------------------------------------------
check_u02() {
  local conf="/etc/security/pwquality.conf"
  if [[ ! -f "$conf" ]]; then
    record_result "U-02" "계정관리" "패스워드 복잡성 설정" "상" "취약" \
      "pwquality.conf 파일 없음" "libpam-pwquality 설치 및 minlen>=8, 문자 조합(dcredit/ucredit/lcredit/ocredit=-1) 설정"
    return
  fi
  local minlen dcredit ucredit lcredit ocredit
  minlen="$(grep -iE '^[[:space:]]*minlen[[:space:]]*=' "$conf" | tail -n1 | cut -d'=' -f2 | tr -d ' ')"
  dcredit="$(grep -iE '^[[:space:]]*dcredit[[:space:]]*=' "$conf" | tail -n1 | cut -d'=' -f2 | tr -d ' ')"
  ucredit="$(grep -iE '^[[:space:]]*ucredit[[:space:]]*=' "$conf" | tail -n1 | cut -d'=' -f2 | tr -d ' ')"
  lcredit="$(grep -iE '^[[:space:]]*lcredit[[:space:]]*=' "$conf" | tail -n1 | cut -d'=' -f2 | tr -d ' ')"
  ocredit="$(grep -iE '^[[:space:]]*ocredit[[:space:]]*=' "$conf" | tail -n1 | cut -d'=' -f2 | tr -d ' ')"

  if [[ "${minlen:-0}" -ge 8 && "${dcredit:-0}" -le -1 && "${lcredit:-0}" -le -1 && "${ocredit:-0}" -le -1 ]]; then
    record_result "U-02" "계정관리" "패스워드 복잡성 설정" "상" "양호" \
      "minlen=${minlen}, d=${dcredit}, u=${ucredit:-unset}, l=${lcredit}, o=${ocredit}" "현재 설정 유지"
  else
    record_result "U-02" "계정관리" "패스워드 복잡성 설정" "상" "취약" \
      "minlen=${minlen:-미설정}, d=${dcredit:-미설정}, u=${ucredit:-미설정}, l=${lcredit:-미설정}, o=${ocredit:-미설정}" \
      "/etc/security/pwquality.conf에 minlen=8 이상 및 dcredit/ucredit/lcredit/ocredit=-1 설정"
  fi
}

# ------------------------------------------------------------------------------
# U-03: 계정 잠금 임계값 설정
# ------------------------------------------------------------------------------
check_u03() {
  local conf="/etc/security/faillock.conf"
  local pam="/etc/pam.d/common-auth"
  local deny=""
  if [[ -f "$conf" ]]; then
    deny="$(grep -iE '^[[:space:]]*deny[[:space:]]*=' "$conf" | tail -n1 | cut -d'=' -f2 | tr -d ' ')"
  fi
  if [[ -z "$deny" && -f "$pam" ]]; then
    deny="$(grep -oE 'deny=[0-9]+' "$pam" | head -n1 | cut -d'=' -f2)"
  fi

  if [[ -n "$deny" && "$deny" -gt 0 && "$deny" -le 10 ]]; then
    record_result "U-03" "계정관리" "계정 잠금 임계값 설정" "상" "양호" \
      "로그인 실패 잠금 임계값 deny=${deny}" "현재 설정 유지"
  else
    record_result "U-03" "계정관리" "계정 잠금 임계값 설정" "상" "취약" \
      "deny=${deny:-미설정}" "/etc/security/faillock.conf 또는 PAM 설정에 deny=5 (10 이하) 적용"
  fi
}

# ------------------------------------------------------------------------------
# U-04: 패스워드 파일 보호 (쉐도우 패스워드 사용)
# ------------------------------------------------------------------------------
check_u04() {
  local plain_cnt
  plain_cnt="$(awk -F: '$2 != "x" && $2 != "*" && $2 != "!" {print $1}' /etc/passwd | wc -l)"
  if [[ -f /etc/shadow && "$plain_cnt" -eq 0 ]]; then
    record_result "U-04" "계정관리" "패스워드 파일 보호" "상" "양호" \
      "/etc/shadow 존재, /etc/passwd 평문·비보호 계정 0건" "현재 설정 유지"
  else
    record_result "U-04" "계정관리" "패스워드 파일 보호" "상" "취약" \
      "/etc/shadow 미존재 또는 비보호 계정 ${plain_cnt}건" "pwconv 명령으로 쉐도우 패스워드 적용"
  fi
}

# ------------------------------------------------------------------------------
# 공통 파일 소유자/권한 점검 헬퍼
# ------------------------------------------------------------------------------
check_file_perm() {
  local code="$1"
  local title="$2"
  local filepath="$3"
  local max_perm="$4"

  if [[ ! -e "$filepath" ]]; then
    record_result "$code" "파일·디렉터리" "$title" "상" "양호" \
      "${filepath} 미존재" "파일 생성 시 root 소유 및 ${max_perm} 이하 권한 적용"
    return
  fi

  local owner perm
  owner="$(stat -c '%U' "$filepath")"
  perm="$(stat -c '%a' "$filepath")"

  if [[ "$owner" == "root" && "$perm" -le "$max_perm" ]]; then
    record_result "$code" "파일·디렉터리" "$title" "상" "양호" \
      "${filepath} (소유자: ${owner}, 권한: ${perm})" "현재 설정 유지"
  else
    record_result "$code" "파일·디렉터리" "$title" "상" "취약" \
      "${filepath} (소유자: ${owner}, 권한: ${perm} / 기준: root, ${max_perm} 이하)" \
      "chown root ${filepath} && chmod ${max_perm} ${filepath}"
  fi
}

# ------------------------------------------------------------------------------
# U-13: 주요 불필요 SUID/SGID 설정 파일 점검
# ------------------------------------------------------------------------------
check_u13() {
  local targets=(/sbin/dump /usr/bin/lpq-lpd /usr/bin/newgrp /sbin/restore /usr/bin/lpr /usr/sbin/lpc /sbin/unix_chkpwd /usr/bin/lpr-lpd /usr/sbin/lpc-lpd /usr/bin/at /usr/bin/lprm /usr/sbin/traceroute /usr/bin/lpq /usr/bin/lprm-lpd)
  local found=()
  for f in "${targets[@]}"; do
    if [[ -e "$f" && ( -u "$f" || -g "$f" ) ]]; then
      found+=("$f")
    fi
  done

  if [[ "${#found[@]}" -eq 0 ]]; then
    record_result "U-13" "파일·디렉터리" "불필요 SUID/SGID 파일 점검" "상" "양호" \
      "KISA 주요 점검 대상 SUID/SGID 파일 0건" "정기적으로 SUID/SGID 파일 목록 모니터링"
  else
    record_result "U-13" "파일·디렉터리" "불필요 SUID/SGID 파일 점검" "상" "취약" \
      "SUID/SGID 설정 발견(${#found[@]}건): ${found[*]}" "불필요 파일에 chmod -s 적용"
  fi
}

# ------------------------------------------------------------------------------
# U-17: $HOME/.rhosts, /etc/hosts.equiv 사용 금지
# ------------------------------------------------------------------------------
check_u17() {
  local found=()
  [[ -f /etc/hosts.equiv ]] && found+=("/etc/hosts.equiv")
  [[ -f /root/.rhosts ]] && found+=("/root/.rhosts")
  while IFS= read -r f; do
    [[ -n "$f" ]] && found+=("$f")
  done < <(find /home -maxdepth 2 -name ".rhosts" 2>/dev/null || true)

  if [[ "${#found[@]}" -eq 0 ]]; then
    record_result "U-17" "파일·디렉터리" "hosts.equiv 및 .rhosts 금지" "상" "양호" \
      "/etc/hosts.equiv 및 .rhosts 파일 미존재" "현재 설정 유지"
  else
    record_result "U-17" "파일·디렉터리" "hosts.equiv 및 .rhosts 금지" "상" "취약" \
      "발견 파일: ${found[*]}" "r-command 미사용 시 해당 파일 삭제"
  fi
}

# ------------------------------------------------------------------------------
# U-18: 접속 IP 및 포트 제한 (TCP Wrapper)
# ------------------------------------------------------------------------------
check_u18() {
  local deny_file="/etc/hosts.deny"
  local allow_file="/etc/hosts.allow"
  local has_deny="no"
  if [[ -f "$deny_file" ]] && grep -qiE '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL' "$deny_file"; then
    has_deny="yes"
  fi

  if [[ "$has_deny" == "yes" ]]; then
    record_result "U-18" "파일·디렉터리" "접속 IP 및 포트 제한" "상" "양호" \
      "/etc/hosts.deny에 ALL: ALL 정책 적용됨" "허용 IP는 /etc/hosts.allow 및 방화벽(ufw/iptables)으로 관리"
  else
    record_result "U-18" "파일·디렉터리" "접속 IP 및 포트 제한" "상" "취약" \
      "/etc/hosts.deny에 ALL: ALL 설정 미적용" "/etc/hosts.deny에 'ALL: ALL' 추가 및 /etc/hosts.allow에 허용 대역 지정"
  fi
}

# ------------------------------------------------------------------------------
# U-46: 패스워드 최소 길이 설정 (/etc/login.defs)
# ------------------------------------------------------------------------------
check_u46() {
  local val
  val="$(grep -iE '^[[:space:]]*PASS_MIN_LEN[[:space:]]+' /etc/login.defs 2>/dev/null | tail -n1 | awk '{print $2}')"
  if [[ -n "$val" && "$val" -ge 8 ]]; then
    record_result "U-46" "계정관리" "패스워드 최소 길이 설정" "중" "양호" \
      "PASS_MIN_LEN=${val} (기준: 8 이상)" "현재 설정 유지"
  else
    record_result "U-46" "계정관리" "패스워드 최소 길이 설정" "중" "취약" \
      "PASS_MIN_LEN=${val:-미설정} (기준: 8 이상)" "/etc/login.defs에 PASS_MIN_LEN 8 이상 설정"
  fi
}

# ------------------------------------------------------------------------------
# U-47: 패스워드 최대 사용기간 설정 (/etc/login.defs)
# ------------------------------------------------------------------------------
check_u47() {
  local val
  val="$(grep -iE '^[[:space:]]*PASS_MAX_DAYS[[:space:]]+' /etc/login.defs 2>/dev/null | tail -n1 | awk '{print $2}')"
  if [[ -n "$val" && "$val" -gt 0 && "$val" -le 90 ]]; then
    record_result "U-47" "계정관리" "패스워드 최대 사용기간 설정" "중" "양호" \
      "PASS_MAX_DAYS=${val} (기준: 90일 이하)" "현재 설정 유지"
  else
    record_result "U-47" "계정관리" "패스워드 최대 사용기간 설정" "중" "취약" \
      "PASS_MAX_DAYS=${val:-미설정} (기준: 90일 이하)" "/etc/login.defs에 PASS_MAX_DAYS 90 설정"
  fi
}

# ------------------------------------------------------------------------------
# U-56: UMASK 설정 관리 (/etc/profile, /etc/login.defs)
# ------------------------------------------------------------------------------
check_u56() {
  local prof_umask defs_umask
  prof_umask="$(grep -iE '^[[:space:]]*umask[[:space:]]+[0-9]+' /etc/profile 2>/dev/null | tail -n1 | awk '{print $2}')"
  defs_umask="$(grep -iE '^[[:space:]]*UMASK[[:space:]]+[0-9]+' /etc/login.defs 2>/dev/null | tail -n1 | awk '{print $2}')"
  local effective="${prof_umask:-$defs_umask}"

  if [[ "$effective" == "022" || "$effective" == "0022" || "$effective" == "027" || "$effective" == "0027" ]]; then
    record_result "U-56" "파일·디렉터리" "UMASK 설정 관리" "중" "양호" \
      "profile=${prof_umask:-미설정}, login.defs=${defs_umask:-미설정}" "현재 설정 유지"
  else
    record_result "U-56" "파일·디렉터리" "UMASK 설정 관리" "중" "취약" \
      "profile=${prof_umask:-미설정}, login.defs=${defs_umask:-미설정} (기준: 022 이상)" \
      "/etc/profile에 'umask 022' 및 /etc/login.defs에 'UMASK 022' 설정"
  fi
}

# ------------------------------------------------------------------------------
# 15개 항목 순차 실행
# ------------------------------------------------------------------------------
check_u01
check_u02
check_u03
check_u04
check_file_perm "U-07" "/etc/passwd 소유자 및 권한" "/etc/passwd" 644
check_file_perm "U-08" "/etc/shadow 소유자 및 권한" "/etc/shadow" 400
check_file_perm "U-09" "/etc/hosts 소유자 및 권한" "/etc/hosts" 600
check_file_perm "U-11" "/etc/rsyslog.conf 소유자 및 권한" "/etc/rsyslog.conf" 640
check_file_perm "U-12" "/etc/services 소유자 및 권한" "/etc/services" 644
check_u13
check_u17
check_u18
check_u46
check_u47
check_u56

# 준수율 계산
SCORE=0
if [[ "$TOTAL_CNT" -gt 0 ]]; then
  SCORE=$(( PASS_CNT * 100 / TOTAL_CNT ))
fi

# ------------------------------------------------------------------------------
# HTML 진단 보고서 생성
# ------------------------------------------------------------------------------
cat << EOF > "$HTML_FILE"
<!DOCTYPE html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <title>KISA Linux CCE 취약점 진단 보고서 (${PHASE})</title>
  <style>
    body { font-family: 'Malgun Gothic', 'Apple SD Gothic Neo', sans-serif; background: #f8fafc; color: #1e293b; margin: 0; padding: 28px; }
    .wrap { max-width: 1180px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 28px 32px; box-shadow: 0 4px 14px rgba(15,23,42,0.06); }
    .header { border-bottom: 2px solid #0b192c; padding-bottom: 14px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-end; }
    .header h1 { margin: 0; font-size: 22px; color: #0b192c; }
    .meta { font-size: 13px; color: #475569; margin-top: 6px; }
    .phase-tag { background: #0284c7; color: #fff; font-weight: 700; font-size: 12px; padding: 4px 12px; border-radius: 999px; text-transform: uppercase; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 22px; }
    .kpi { background: #f8fafc; border: 1px solid #e2e8f0; border-left: 4px solid #0b192c; border-radius: 8px; padding: 12px 16px; }
    .kpi.pass { border-left-color: #16a34a; }
    .kpi.fail { border-left-color: #dc2626; }
    .kpi.score { border-left-color: #0284c7; }
    .kpi .num { font-size: 24px; font-weight: 800; color: #0b192c; }
    .kpi .lbl { font-size: 12px; color: #64748b; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { border-bottom: 1px solid #e2e8f0; padding: 10px 10px; text-align: left; vertical-align: top; }
    th { background: #0b192c; color: #fff; font-weight: 700; }
    tr:nth-child(even) { background: #f8fafc; }
    .mono { font-family: Consolas, monospace; font-size: 12px; color: #334155; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 12px; }
    .badge-pass { background: #dcfce7; color: #166534; }
    .badge-fail { background: #fee2e2; color: #991b1b; }
    .badge-manual { background: #fef3c7; color: #92400e; }
    .sev { font-weight: 700; font-size: 12px; }
    .sev-상 { color: #dc2626; }
    .sev-중 { color: #d97706; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>KISA 주요정보통신기반시설 Linux(CCE) 취약점 진단 보고서</h1>
        <div class="meta">대상 호스트: ${HOST_NAME} | OS: ${OS_INFO} | 진단 일시: $(date '+%Y-%m-%d %H:%M:%S') | 진단자: 남택진</div>
      </div>
      <span class="phase-tag">PHASE: ${PHASE}</span>
    </div>
    <div class="kpi-grid">
      <div class="kpi"><div class="num">${TOTAL_CNT}개</div><div class="lbl">전체 점검 항목</div></div>
      <div class="kpi pass"><div class="num">${PASS_CNT}개</div><div class="lbl">양호 (PASS)</div></div>
      <div class="kpi fail"><div class="num">${FAIL_CNT}개</div><div class="lbl">취약 (FAIL)</div></div>
      <div class="kpi score"><div class="num">${SCORE}%</div><div class="lbl">보안 기준 준수율</div></div>
    </div>
    <table>
      <thead>
        <tr>
          <th style="width:7%;">코드</th>
          <th style="width:11%;">분류</th>
          <th style="width:18%;">점검 항목</th>
          <th style="width:6%;">위험도</th>
          <th style="width:8%;">결과</th>
          <th style="width:25%;">점검 증적 (현재 설정)</th>
          <th style="width:25%;">권고 조치 방안</th>
        </tr>
      </thead>
      <tbody>
        ${HTML_ROWS}
      </tbody>
    </table>
  </div>
</body>
</html>
EOF

echo "=============================================================================="
echo " 진단 완료 | 전체: ${TOTAL_CNT} | 양호: ${PASS_CNT} | 취약: ${FAIL_CNT} | 준수율: ${SCORE}%"
echo " CSV 보고서 : ${CSV_FILE}"
echo " HTML 보고서: ${HTML_FILE}"
echo "=============================================================================="
