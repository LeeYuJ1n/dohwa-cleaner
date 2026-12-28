# 도화가 CLEANER

프로그램 삭제와 잔여 파일·레지스트리 정리를 한 번에 하는 오픈소스 Windows 정리 도구입니다.
광고, 계정, 추적이 없습니다. (Windows 10/11 64비트, Rust + Tauri 2, MIT 라이선스)

An open-source Windows uninstaller that removes programs together with the
leftovers it can attribute to them (folders, registry entries, services,
scheduled tasks, firewall rules, and more), with force delete, install
monitoring, Store app removal, startup management, browser extension removal,
file shredding, and winget update checks. Traces with no name, publisher, or
install-path link to the program cannot be identified and may remain.
No ads, accounts, or tracking.

## 다운로드

[릴리스 페이지](https://github.com/LeeYuJ1n/dohwa-cleaner/releases/tag/v0.1.0)에서
설치 파일 `CLEANER_0.1.0_x64-setup.exe`(약 1MB)이나 포터블
`dohwa-cleaner-v0.1.0-portable.exe`(약 3MB)를 받을 수 있습니다.
SHA256SUMS.txt로 파일이 손상되지 않았는지 확인할 수 있어요. (해시 파일도 같은 릴리스에서 받으므로, 변조 방지용 서명은 아닙니다.)
새 빌드가 나오면 프로그램 안에서 바로 업데이트할 수 있습니다.
(포터블 exe에서 업데이트하면 설치본이 새로 설치되고, 포터블 파일 자체는
옛 버전으로 남습니다. 포터블을 계속 쓰려면 릴리스 페이지에서 새 포터블
파일을 다시 받아주세요.)

코드 서명이 없어서 처음 실행할 때 Windows SmartScreen 경고("Windows의 PC 보호")가
뜰 수 있습니다. "추가 정보" → "실행"을 누르면 실행됩니다.
화면 표시에 Microsoft Edge WebView2 런타임이 필요합니다. Windows 11과
최신 Windows 10에는 기본으로 들어 있고, 설치 파일은 없을 때 자동으로
내려받습니다(인터넷 필요). 포터블 exe는 WebView2가 없는 PC에서는 실행되지
않을 수 있습니다.

## 기능 (v0.1.0)

- 설치된 프로그램 목록 (실제 프로그램 아이콘, 이름/게시자/버전/설치일/크기/설치 위치), 검색·정렬·필터
- 전체 선택으로 전부 선택해 일괄 삭제 (동시 삭제 10개 고정)
- 삭제 전용 화면에서 1단계 프로그램 삭제와 2단계 잔여 파일 삭제를 따로 표시
- 삭제가 끝나면 관련된 잔여 항목을 전부 함께 삭제: 남은 폴더·파일(Program Files,
  ProgramData, AppData, Temp, Public, 문서/다운로드/바탕화면의 이름 일치 항목,
  Prefetch·최근 항목 기록 포함), 바로가기, 시작 프로그램, 레지스트리 심층 검사
  (SOFTWARE 1~3단계, Classes/CLSID·TypeLib·Interface·AppID COM 등록, App Paths,
  SharedDLLs, Shell Extensions, 우클릭 메뉴 확장, MuiCache, 파일 연결 ProgID와
  확장자 연결, URL 프로토콜 핸들러, Chrome/Edge/Firefox 네이티브 메시징 호스트,
  성능 카운터, 이벤트 공급자·채널), 환경 변수 PATH 구간,
  Windows 서비스, 예약 작업, 방화벽 규칙, 게시자와 이름이 모두 일치하는
  드라이버 패키지(pnputil, Microsoft 공급 드라이버 제외)
- 잔여 삭제가 끝나면 다시 검사해 새로 발견된 항목을 최대 2회 더 삭제
  (이미 시도한 항목은 반복하지 않음). 다른 프로그램도 쓰는 확장자 연결은
  기본값을 건드리지 않고 삭제한 프로그램의 연결 목록 항목만 제거
- 잔여 삭제 전에 설치 폴더에서 실행 중인 프로세스(RTSS 등)를 종료해 파일 잠금을
  풀고, 실패하면 프로세스 종료 후 재시도 → 관리자 권한(UAC 승인) 재시도 →
  그래도 잠겨 있으면 재부팅 시 삭제를 예약해 "재부팅 후 삭제 예약"으로 표시
  (휴지통 사용 시에는 예약하지 않음)
- 버전이 붙은 이름(예: MSI Afterburner 4.6.6)도 핵심 단어로 폴더·바로가기·
  레지스트리 키를 찾고, OneDrive 바탕화면 하위 폴더의 바로가기와 게시자 폴더
  (예: WOW6432Node\MSI) 아래 프로그램 키까지 검사 (게시자 폴더 자체는
  다른 제품이 있을 수 있어 통째로 지우지 않음)
- 강제 삭제: 제거 프로그램이 없거나 깨진 프로그램도 실행 중인 프로세스를 종료하고
  설치 폴더·레지스트리·서비스·예약 작업·방화벽 규칙까지 전부 삭제
- 설치 모니터링 ON/OFF 토글: 켜두면 새 프로그램이 설치될 때 이름·전체 용량·형태·
  설치 경로를 Windows 알림으로 알려주고, 설치 전후 차이를 기록해뒀다가 삭제할 때
  기록된 폴더·레지스트리·시작 프로그램까지 함께 삭제 (도구 메뉴에서 설치 파일을
  골라 모니터링하며 설치하는 수동 방식도 가능). 모니터링 기록은 설치 위치와
  겹치는 폴더를 중심으로 남기므로, 이름·경로 근거가 없는 흔적은 기록되지 않을 수 있습니다
- 조용한 삭제가 창도 없이 실패하면 일반 삭제 창으로 자동 재시도
- 삭제·설치 기록 (새로 설치된 프로그램도 기록에 남음), 레지스트리 백업(설정에서 끄기 가능) 폴더 확인.
  작업/방화벽 규칙 백업은 내보낸 파일로 남지만 자동 복원 기능은 없고, 백업 폴더는
  자동으로 정리되지 않으므로 가끔 직접 확인해주세요
- 도구 메뉴: Windows 스토어 앱 삭제(시스템 핵심 앱 보호), 시작 프로그램 켜기/끄기,
  Chrome/Edge 브라우저 확장 삭제, 파일 파쇄(무작위 데이터 3회 덮어쓰기),
  winget 프로그램 업데이트 확인, 설치 모니터링 기록 관리
- 기본(뉴모피즘) 테마, 한국어/영어/중국어/일본어, 프로그램 내 업데이트
- NSIS 설치 파일과 포터블 exe 제공 (SHA256SUMS.txt, build-id.txt 포함).
  업데이트 감지는 버전이 아니라 빌드 ID(build-id.txt)로 비교합니다.
  업데이트 설치가 실패하면 앱 데이터 폴더의 업데이트 실패 로그에 이유가 남고,
  릴리스 페이지에서 설치 파일을 직접 받아 다시 설치하면 됩니다

## 속도 설계

- 조용한 삭제가 가능한 프로그램은 10개까지 동시에 삭제합니다. (10개 고정)
- MSI(MsiExec)와 창이 뜨는 제거 프로그램은 충돌과 클릭 혼란을 막기 위해 항상 1개씩 실행합니다.
- 프로그램 목록은 레지스트리 4개 경로를 병렬로 읽고, 잔여 항목 검사와 삭제도 항목별로 병렬 처리합니다.
- 실행 파일 크기 최적화(LTO, 심볼 제거 등)로 설치 파일이 약 1MB 수준입니다.

## 안전 규칙

- 삭제 전에 지울 목록을 반드시 보여주고 확인받습니다.
- 삭제 명령은 프론트가 준 문자열을 믿지 않고, 레지스트리에서 다시 조회해 실행합니다.
- 잔여 파일과 폴더는 기본적으로 즉시 삭제합니다. (설정에서 휴지통으로 보내기 선택 가능)
- 레지스트리 키는 `.reg` 파일로, 드라이버 패키지는 내보내기(export)로 백업한 뒤에만 삭제합니다. 백업에 실패하면 삭제하지 않습니다. (백업 끄기 설정 시 제외)
- 삭제 전 시스템 복원 지점 만들기가 기본으로 켜져 있습니다. 실패해도 삭제는 바로 진행됩니다.
- Windows 시스템 구성요소는 기본으로 숨기고, 시스템 폴더와 보호된 레지스트리 키는 삭제를 막습니다.
- 문서/다운로드/바탕화면에서는 프로그램/게시자 이름과 일치하는 항목만 잔여로 보고 삭제합니다. 삭제 전 목록에서 확인할 수 있습니다.
- "Control", "Manager"처럼 흔한 일반명 프로그램은 이름이 포함됐다는 이유만으로 무관한 항목을 지우지 않도록 이름 매칭에서 제외합니다. 설치 폴더 경로 기반 매칭은 그대로 적용됩니다.

## 빌드

GitHub Actions의 `Build Windows app` 워크플로를 수동 실행하면
Windows 설치 파일과 포터블 exe를 만들어 기존 v0.1.0 릴리스의 파일만 새 빌드로 교체합니다.
(태그 푸시로는 빌드되지 않습니다. 옛 코드가 새 빌드처럼 배포되는 것을 막기 위해서입니다.)
빌드는 Rust 캐시를 사용해 빠르게 진행합니다.

로컬에서 빌드하려면 Rust, Node.js/npm, Tauri CLI(`npm install -g @tauri-apps/cli@2.8.4`)가
필요하고, 아이콘을 먼저 복원해야 합니다. 로컬 빌드는 Cargo.lock을 생성하는데,
저장소에는 포함하지 않습니다.

```powershell
[IO.File]::WriteAllBytes("src-tauri/icons/icon.png", [Convert]::FromBase64String((Get-Content "src-tauri/icons/icon.png.b64" -Raw)))
tauri icon src-tauri/icons/icon.png
# 다중 크기 고화질 아이콘 복원 (이 단계를 빼면 tauri icon이 만든 아이콘이 들어갑니다)
[IO.File]::WriteAllBytes("src-tauri/icons/icon.ico", [Convert]::FromBase64String((Get-Content "src-tauri/icons/icon.ico.b64" -Raw)))
tauri build
```

## 라이선스

MIT License. 자세한 내용은 [LICENSE](LICENSE)를 확인해주세요.
