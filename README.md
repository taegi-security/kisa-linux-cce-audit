# KISA 주요정보통신기반시설 기준 Linux(CCE) 취약점 자동 진단 프로젝트

Linux 서버의 설정 오류(CCE)를 KISA 주요정보통신기반시설 취약점 분석·평가 기준에 맞춰 자동 점검하고, 조치 전/후(Before/After) 증적을 **CSV 및 HTML 진단 보고서**로 출력하는 Bash 기반 보안 진단 프로젝트입니다.

## 1. 프로젝트 목적
- 별도 에이전트나 Python 의존성 없이 대상 Linux 서버에서 즉시 실행 가능한 **순수 Bash 진단 스크립트** 구현
- 보안 컨설팅 실무 흐름(**취약점 진단 → 증적·보고서 산출 → 보안 조치(Hardening) → 재진단 검증**)을 로컬 Ubuntu 환경에서 재현

## 2. 점검 항목 (KISA 핵심 15개 항목)
| 코드 | 분류 | 점검 항목 | 위험도 | 판단 기준 |
| :--- | :--- | :--- | :---: | :--- |
| U-01 | 계정관리 | root 계정 원격 접속 제한 | 상 | `PermitRootLogin no` |
| U-02 | 계정관리 | 패스워드 복잡성 설정 | 상 | `minlen >= 8` 및 문자 조합 적용 |
| U-03 | 계정관리 | 계정 잠금 임계값 설정 | 상 | `deny <= 10` |
| U-04 | 계정관리 | 패스워드 파일 보호 | 상 | `/etc/shadow` 사용 및 `/etc/passwd` 평문 없음 |
| U-07 | 파일·디렉터리 | `/etc/passwd` 소유자 및 권한 | 상 | `root`, `644` 이하 |
| U-08 | 파일·디렉터리 | `/etc/shadow` 소유자 및 권한 | 상 | `root`, `400` 이하 |
| U-09 | 파일·디렉터리 | `/etc/hosts` 소유자 및 권한 | 상 | `root`, `600` 이하 |
| U-11 | 파일·디렉터리 | `/etc/rsyslog.conf` 소유자 및 권한 | 상 | `root`, `640` 이하 |
| U-12 | 파일·디렉터리 | `/etc/services` 소유자 및 권한 | 상 | `root`, `644` 이하 |
| U-13 | 파일·디렉터리 | 불필요 SUID/SGID 파일 점검 | 상 | 주요 불필요 파일 SUID/SGID 미설정 |
| U-17 | 파일·디렉터리 | `hosts.equiv` 및 `.rhosts` 금지 | 상 | 파일 미존재 |
| U-18 | 파일·디렉터리 | 접속 IP 및 포트 제한 | 상 | `/etc/hosts.deny`에 `ALL: ALL` 적용 |
| U-46 | 계정관리 | 패스워드 최소 길이 설정 | 중 | `PASS_MIN_LEN >= 8` |
| U-47 | 계정관리 | 패스워드 최대 사용기간 설정 | 중 | `PASS_MAX_DAYS <= 90` |
| U-56 | 파일·디렉터리 | UMASK 설정 관리 | 중 | `UMASK 022` 이상 |

## 3. 실행 방법 (WSL2 Ubuntu 기준)
```bash
# 1. 실행 권한 부여
chmod +x *.sh

# 2. 취약 테스트 환경 구성 (원본 설정은 /tmp/kisa_lab_backup 자동 백업)
sudo bash 01_setup_vulnerable_lab.sh

# 3. 조치 전(Before) 취약점 진단 실행 -> reports/ 폴더에 CSV, HTML 생성
sudo bash kisa_linux_audit.sh before

# 4. KISA 기준 보안 조치(Hardening) 적용
sudo bash 02_harden_linux.sh

# 5. 조치 후(After) 재진단 실행 -> 개선 결과 비교 확인
sudo bash kisa_linux_audit.sh after
```

## 4. 산출물 확인 (Windows 브라우저에서 바로 열기)
WSL2 Ubuntu 터미널에서 아래 명령어를 치면 생성된 HTML 보고서 폴더가 Windows 탐색기로 바로 열립니다.
```bash
explorer.exe reports
```
