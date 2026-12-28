# Kali Linux Zeek + Fail2ban 자동 차단 실습

Kali Linux 한 대에서 Zeek로 HTTP 요청을 탐지하고 Fail2ban과 nftables로 의심 IP를 자동 차단합니다. 차단 중에도 정상 클라이언트가 계속 접속할 수 있는지 확인하고, 수동 해제와 자동 해제 후 시험 클라이언트의 통신이 복구되는지 검증합니다.

**총 400분** · 50분 × 8차시 · 이론 30% (120분) · 실습 및 평가 70% (280분) · **100점 만점**

## 1. 교육 자료 다운로드

| 구분 | 파일 | 주요 내용 |
|---|---|---|
| 교수자용 HTML | [KZ8_Instructor.html](./KZ8_Instructor.html) | 강의 내용, 명령어, 예상 결과, 정답 및 평가 |
| 학생용 HTML | [KZ8_Student.html](./KZ8_Student.html) | 단계별 실습 절차, 확인 과제, 장애 해결 |
| 실습 파일 ZIP | [KZ8_Lab.zip](./KZ8_Lab.zip) | 자동화 스크립트, 탐지 정책, 설정 파일, 보고서 양식 |
| 정답 파일 ZIP | [KZ8_Key.zip](./KZ8_Key.zip) | 완성 코드, 모범 답안, 예상 결과표, 채점 기준 |

처음 실습한다면 학생용 HTML과 실습 ZIP을 내려받으세요. HTML은 브라우저에서 열고 ZIP은 Kali Linux의 `~/Downloads`에 저장합니다.

## 2. 실습 아키텍처

VMware Workstation Pro의 Kali Linux VM 안에 Linux 네트워크 네임스페이스 두 개를 만들어 기존 RHEL Docker 서버(`10.10.10.40:8088`) 환경을 재현합니다. 시험 IP와 정상 IP는 같은 클라이언트 네임스페이스에서 사용합니다.

```mermaid
flowchart TD
    subgraph K["Kali Linux VM"]
        A["kz8c · 시험 IP 192.0.2.2"] -->|HTTP| S["kz8s · HTTP 서버 192.0.2.1:8088"]
        B["kz8c · 정상 IP 192.0.2.3"] -->|HTTP| S
        S -.-> T["tcpdump 패킷 수집"]
        T --> Z["Zeek 분석"]
        Z --> L["notice.log"]
        L --> P["Python 이벤트 검증"]
        P --> F{"Fail2ban · 동일 IP에서 120초 이내 3회 탐지?"}
        F -->|미만| H["통신 허용"]
        F -->|충족| N["kz8s · nftables로 해당 IP 차단"]
        N --> V["시험 IP 차단 및 정상 IP 접속 확인"]
        V --> M["1차 시험 · 수동 해제"]
        V --> U["2차 시험 · 60초 후 자동 해제"]
        M --> R["두 IP 모두 HTTP 200 확인"]
        U --> R
    end
```

| 구성 요소 | 주소 또는 실행 위치 | 역할 |
|---|---|---|
| Kali 관리망 | `192.168.201.30` | SSH 관리 |
| Kali 실습망 | `10.10.10.30` | 기존 VMware 실습망 |
| `kz8c` | `192.0.2.2` | 차단 시험용 출발지 |
| `kz8c` | `192.0.2.3` | 정상 통신 대조군 |
| `kz8s` | `192.0.2.1:8088` | 보호 대상 HTTP 서버 |
| Fail2ban | 독립 인스턴스 | 탐지 횟수 집계 및 차단·해제 결정 |
| nftables | `kz8s` 내부 | 패킷 차단 및 해제 |

> 관리망 SSH와 기존 Docker 서비스에 영향을 주지 않도록 차단 규칙은 실습용 서버 네임스페이스 `kz8s` 안에서만 적용합니다.

## 3. 8차시 교육과정

| 차시 | 교육 주제 | 핵심 실습 | 배점 |
|---|---|---|---:|
| 1 | Zeek 및 Fail2ban 설치 | 패키지 설치, 버전 확인 | 10 |
| 2 | 격리 네트워크 구축 | 네임스페이스, veth, HTTP 서버 구성 | 10 |
| 3 | Zeek 사용자 정의 탐지 | `notice.log` 및 JSON 검증 | 10 |
| 4 | Fail2ban 정책 구성 | Filter, Jail, Action 연결 | 10 |
| 5 | 의심 IP 자동 차단 | 임계값 도달 후 두 IP의 접속 결과 비교 | 20 |
| 6 | 수동 차단 해제 | `unbanip` 실행 및 통신 복구 확인 | 15 |
| 7 | 자동 차단 해제 | 재차단 후 `bantime` 만료 및 복구 확인 | 15 |
| 8 | 통합 평가 | 증거 수집, 보고서 작성, 환경 정리 | 10 |
| **합계** | **400분** | **8차시** | **100** |

## 4. 핵심 자동 차단 정책

Zeek가 `/lab-check` 요청을 `Lab::Marker` 이벤트로 기록하면 Python 스크립트가 이벤트를 검증합니다. Fail2ban은 같은 IP에서 120초 안에 세 번째 이벤트가 확인되면 차단을 시작합니다.

| 설정 | 적용값 |
|---|---|
| Zeek 탐지 이벤트 | `Lab::Marker` |
| 탐지 URI | `/lab-check` |
| 보호 포트 | TCP 8088 |
| 차단 임계값 | `maxretry = 3` |
| 탐지 시간 범위 | `findtime = 120`초 |
| 자동 차단 시간 | `bantime = 60`초 |
| 방화벽 | nftables |
| 차단 시험 IP | `192.0.2.2` |
| 정상 대조군 | `192.0.2.3` |

참고 문서 · [The Book of Zeek — Notice Framework](https://docs.zeek.org/en/current/frameworks/notice.html)

## 5. 빠른 실습 실행

Kali Linux에서 Docker가 실행 중이고 `sudo`를 사용할 수 있는지 확인합니다. 아래 명령은 같은 터미널에서 순서대로 실행합니다.

### ① 필수 패키지와 Zeek 이미지 준비

```bash
sudo apt update
sudo apt install -y \
  fail2ban nftables iproute2 \
  curl jq tcpdump python3 unzip zip

sudo docker pull zeek/zeek:latest
```

### ② 실습 파일 압축 해제

```bash
cd ~/Downloads
unzip KZ8_Lab.zip
cd KZ8
```

### ③ 통합 실습 실행

```bash
sudo bash lab.sh demo
```

### ④ 차단 및 해제 순서 검증

```bash
sudo python3 verify.py
```

6절의 예상 결과와 비교하고, 환경을 정리하기 전에 검증 출력과 접속 결과를 보고서에 기록합니다.

### ⑤ 실습 환경 정리

```bash
sudo bash lab.sh down
```

## 6. 차단 및 해제 예상 결과

세 번째 이벤트를 발생시킨 요청과 차단 적용 후 보내는 확인 요청을 구분합니다. 아래 표의 시간 초과는 **차단 규칙이 적용된 뒤 새로 보낸 요청**을 기준으로 합니다.

| 실습 단계 | 시험 IP `192.0.2.2` | 정상 IP `192.0.2.3` | 판정 |
|---|---|---|---|
| 초기 접속 | HTTP 200 | HTTP 200 | 허용 |
| 이벤트 2회 | HTTP 200 | HTTP 200 | 허용 |
| 3회 탐지 후 차단 적용 | 시간 초과 | HTTP 200 | 자동 차단 |
| 수동 해제 | HTTP 200 | HTTP 200 | 복구 |
| 다시 3회 탐지 후 차단 적용 | 시간 초과 | HTTP 200 | 재차단 |
| 재차단 후 60초 만료 및 해제 | HTTP 200 | HTTP 200 | 자동 복구 |

### 최종 검증 예상 출력

```json
{
  "events": 6,
  "decisions": ["Ban", "Unban", "Ban", "Unban"],
  "sequence_ok": true
}
```

**통과 기준**은 이벤트 6건과 차단·해제 순서가 일치하고, 두 번의 차단 구간 모두 정상 IP가 HTTP 200을 유지하는 것입니다. 두 IP가 동시에 시간 초과되면 HTTP 서버 상태와 네임스페이스 간 연결을 먼저 확인합니다.

## 7. 실습 제공 파일

| 파일명 | 기능 |
|---|---|
| `lab.sh` | 실습 환경 구축, 통합 실행 및 정리 |
| `marker.zeek` | 사용자 정의 Zeek 탐지 정책 |
| `bridge.py` | `notice.log` 이벤트 검증 및 변환 |
| `filter.conf` | Fail2ban 정규표현식 필터 |
| `jail.conf` | 탐지 횟수 및 차단 시간 설정 |
| `action.conf` | 자동 차단 및 해제 동작 |
| `table.nft` | nftables 방화벽 정책 |
| `test.py` | 이벤트 처리 단위 테스트 |
| `verify.py` | 차단 및 해제 순서 검증 |
| `worksheet.md` | 학생 실습 보고서 |
| `rubric.csv` | 교수자 채점 기준 |
| `expected.csv` | 예상 결과표 |

**배포 자료의 사전 검증 범위**에는 ZIP 무결성 확인, Bash 문법 검사, Python 이벤트 검증 11개 항목, 모의 로그 기반 차단·해제 판정 검사가 포함됩니다. 실제 패킷 차단과 통신 복구는 실습 VM에서 6절의 접속 결과와 대조해 확인합니다.
