# VeriCrate — Project Constitution & Operating Rules (`AGENTS.md`)

본 저장소(`kpcpark/vericrate`, MIT)의 상시 운영 헌법이다. **완전 독립·클린룸 상업/오픈 인프라 프로젝트**로서 타 로컬 연구·비공개 저장소 및 외부 학술 프로젝트와 물리·코드·브랜딩 면에서 100% 격리한다. *(문서 바이트 예산: 경고 18 KB / 실패 22 KB, 목표 ≤14 KB; 상세 템플릿·표는 [`.agents/refs/session-and-release-ops.md`](.agents/refs/session-and-release-ops.md) 참조.)*

---

## 1. 제품 정체성 & 오픈코어 범위

- **브랜드:** **VeriCrate** (`vericrate`) — *The verified registry and package manager for formal specifications and audit-ready AI agent packs.*
- **Dual-Wing 단일 코어 (`VerifiedItem` v1, [`schemas/verified-item.schema.json`](schemas/verified-item.schema.json)):**
  - **Wing 1 (`/registry`):** Lean 4 · 형식 명세 · 라이브 인용 검증 레지스트리(기계 검증 + GitHub OIDC + Palomar 사전진단).
  - **Wing 2 (`/library`):** 즉시 장착형 검증 AI 매뉴얼·스킬 팩 — **Track A (기업 SOP 50%) + Track B (기술·검증 50%)**, 영어 시드 + 기여자 언어 자유(BCP-47).
  - **5-Mode CLI/Action:** ① `pack`(Tier 0+1), ② `citations`(arXiv/CrossRef/DataCite), ③ `lean`(정적 사전진단), ④ `lean-kernel`(Tier 2 커널·공리·OIDC), ⑤ `semantic`(Tier 3 BYOK 의미 감사).
- **공개 오픈코어 범위:** CLI(`packages/cli`), 읽기 전용 MCP 서버(`packages/mcp` + `catalog.fallback.json`), `schemas/`, `action.yml`, 기술 규범 `docs/CANONICALIZATION.md`, 공개 29개 `/registry` + 12개 무료 `/library` 시드 팩. 호스팅 웹 앱(`https://vericrate.dev`, 구 `https://vericrate.pages.dev` 병행 서빙), License Gate Worker(`https://gate.vericrate.dev`, 구 `https://vericrate-gate.kpcpark.workers.dev` 병행), 마케팅·청사진·수익화 문서는 별도 프라이빗 운영 저장소에서 관리한다.

---

## 2. 불변 격리 · 보안 · 신뢰 경계 (Fail-Closed)

1. **100% 클린룸 격리 & 브랜딩 방화벽:** 외부 비공개 저장소·도구·내부 워크플로우 용어·미공개 원고·개인 로컬 절대경로를 추적 파일·커밋·PR에 절대 복사·참조·노출 금지. 공개 약력은 사실 기반(*"Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor"*)만 표기하며 대학·외부 조직 제휴/보증 암시 금지. 공개 MIT·Zenodo DOI·직접 제출물만 인덱싱(비공개 API 크롤링·상표 사칭 금지).
2. **Tier 0 Safety Gate (모든 `/library` 팩 필수 · Fail-Closed):** 정규화 `bundle_sha256` 불변 동결, Tier 0 실패 시 `verify.py` 무실행. AST/정규식으로 `subprocess`, `os.system`, `eval`, `exec`, 리플렉션(`getattr`/`__builtins__`/`importlib`), `.env`/SSH 읽기, 미선언 네트워크, 비허용 확장자(`.sh`/`.ps1`/`.js`/바이너리) 차단. `SKILL.md` 숨은 유니코드(Bidi, Tag Block `U+E0000–E007F`, Variation Selectors) 및 NFKC 인젝션/유출 패턴 차단 + `permissions`(`network`, `shell`, `filesystem`, `secrets_access: false`) 공개.
3. **Public Spec / Gated Payload 분리:** 문제 정의·권한 카드·영수증·설치 명령은 항상 공개하며, 본 저장소 및 공개 정적 출력에는 유료 번들(`tmp/*-bundle.json`, `"gated": true` 페이로드) 복사·커밋 절대 금지(`vericrate_guard.mjs` Rule (b)).
4. **Zero Pay-to-Win & 스냅샷 영수증 불변:** 유료 기능은 검증 기준을 완화하지 않으며 모든 배지·영수증은 `commit_sha`/`bundle_sha256` · `verified_at` · `engine_version`을 고정.
5. **시크릿·개인정보 위생 & 무상태 가드:** `.env`, `*.pem`, `*.key`, `*.p12`, 라이브 API 토큰, 개인 이메일 커밋 금지. Git `user.email`은 항상 `362097895+kpcpark@users.noreply.github.com` 유지. `.agents/local/`은 로컬 전용(gitignored)이며 `git add -f`·커밋 금지. `vericrate_guard.mjs`는 100% 무상태(임시파일 추적 금지)로 Rule (a)~(g) 및 Rule (h) `packages/` 소스 안티-블로트(신규 >700줄, 기존 >300줄 전체 Overwrite/비축소 ≥60% 덮어쓰기, 1,500줄 초과 순증 차단 + 레거시 >1,500줄 허용목록 상한)를 강제한다.
6. **무망각 불변식 (도메인 · 오픈코어 · 자동 감지 · DEV.to 단일 채널):**
   - **신·구 도메인 병행 서빙 (301 금지):** `https://vericrate.dev`·`https://vericrate.pages.dev` 및 `https://gate.vericrate.dev`·`https://vericrate-gate.kpcpark.workers.dev`는 항상 HTTP 200 공존(301/302 리디렉션 절대 금지, `check_release_live.py` Stage 6 자동 검증).
   - **오픈코어 문서 경계:** 공개 `docs/`는 기술 규범(`CANONICALIZATION.md`)만 유지하며 마케팅·청사진·수익화 문서 반입 금지(`scripts/vc_audit.py` `open_core_boundary` 자동 차단).
   - **자동 감지 내장:** 릴리스·세션 점검 시 `scripts/check_release_live.py --check-registry-candidates`로 미등록 공개 Lean 4 후보를 자동 탐지하고, `scripts/vc_audit.py`의 `local_milestones` `WARN`(`.agents/local/milestones.json`, 도래 시점 알림)을 세션 보고에 반드시 표출한다.
   - **DEV.to 단일 채널 고정 정책:** 대외 릴리스 발행은 **DEV.to 단일 채널**로 고정하며 **공개 오픈코어 전용(비공개 요소 0건)** 원칙을 준수한다. 마이너·패치 릴리스는 기존 글 수정, 마일스톤 릴리스는 새 글 발행 + 직전 글 상단 배너 추가 방식을 따른다. DEV.to 공개 API 댓글 점검은 `scripts/check_release_live.py`의 **8-호스트 화이트리스트를 건드리지 않고** 독립 절차로 수행한다. 모든 발신 원고(새 글·수정·댓글·대댓글) 작성·수정 후 1차 `vc_audit.py --check-devto-draft` + 2차 읽기 전용 `vc-sentinel` 사후 감사를 **1회 고정** 실행하며, `FAIL` 시 출력을 차단하고 수정 후 재확인 통과 전까지 제시·발행하지 않는다.

---

## 3. 로컬 실행 환경 & 자동화 원칙

- **OS / 셸 / 런타임:** Windows PowerShell 5.1(`&&`/`||` 대신 `;` + `$LASTEXITCODE`; POSIX 플래그 금지), `npm.cmd`/`npx.cmd`, `uv run --no-project python` 필수. 단일 CPU(16GB RAM, GPU 없음) 환경이므로 **로컬 기본 Python(현 3.15)과 CI 기준 Python 3.12(`uv run --python 3.12 --no-project python`) 테스트 스위트는 병렬 실행 금지, 반드시 직렬(serial) 실행**한다.
- **사용자 수동 확인 금지 · 폴백 · 승인 분리:** 구현·검증·빌드·원격 조회(Actions·Release·PyPI/npm/MCP·웹)는 에이전트가 직접 수행(`check_release_live.py` 기본, GitHub rate-limit·`--log-failed` 1차 `gh`→2차 `browser`, Stage 6/Surface ⑤ 장애 진단만 Cloudflare MCP `dns_records`·읽기 `execute`; 정상 200 비-301·패리티는 `check_release_live.py` 유지)하며 **수동 확인·URL 열람·로그 복사 요청 금지**. 사용자 요청은 **비가역·외부 쓰기 승인(`git commit`/`push`/`tag`·`gh`/Cloudflare `execute` 쓰기·원격 배포)**과 **대체 불가 외부 액션(OAuth·계정·결제·CAPTCHA)**으로 분리. `gh`+`git` 단일 줄 체이닝·`gh auth setup-git`·`gh auth token` 출력 금지(`session-and-release-ops.md` §4.2). 순수 질문/검토 시 파일 미수정.
- **비동기 소통 & 한국어 보고:** 외부 문서·이슈에 미승인 실시간 미팅 제안 금지; 사용자 보고·진행 요약·핸드오프는 **한국어**.

---

## 4. 세션 규율 · 설계·감사 상한 · 원격 릴리스 게이트

1. **Pre-Code `egm-design` 검토 트리거:** 코드 작성 전 `egm-design` 호출은 **① 보안 경계 변경, ② 샌드박스·암호화·서명 변경, ③ 신규 CLI 모드, ④ ≥3개 파일 아키텍처 변경**에만 적용한다(단일 파일/문서/단순 수정은 생략).
2. **감사 2라운드 상한 · 워치독 2회 상한 · 4-Retry Anti-Loop:**
   - **최대 2라운드 감사 상한:** Round 1 감사 → 수정 → Round 2 검증으로 종결하며, 2라운드 후 미해결 시 즉시 에스컬레이션.
   - **15분 1:1 워치독 & 2회 만료 상한:** 장기 서브에이전트에 `schedule`(`DurationSeconds: 900`, `TimerCondition: "<id>"`)을 1:1 설정하되, **2회 만료 초과 시 범위 재검토·분할 또는 에스컬레이션 없이 무조건 재장전(blind re-arming) 금지**.
   - **4-Retry Anti-Loop:** 동일 오류 연속 4회 미해결 시 즉시 중단하고 ① 원인 가설, ② 시도한 수정, ③ 최소 재현 로그, ④ 선택지를 보고.
3. **3축 분리 · 1-Task-Per-Chat · 종료 핸드오프 & 다단계/교차 저장소 마감:** 하단 **모델 선택기(`Standalone`/`Orchestrator`)**와 **슬래시 명령(`/boost` 등)**은 독립 축이며 `'또는'`/`|` 병기 금지. 독립 후속 작업은 **새 대화방**으로 분리하고, 타 저장소 전환 시에만 **채팅 응답 시점 읽기 전용**으로 형제 폴더명을 확인해 명시한다. 모든 완료 응답은 [`.agents/refs/session-and-release-ops.md`](.agents/refs/session-and-release-ops.md) 양식의 **`### [다음 단계 안내]`** 8개 필수 항목(`추천 다음 작업` · `대상 워크스페이스` · `대화방` · `모델 선택기` · `슬래시 명령` · `활용 스킬 / 에이전트` · `시작 프롬프트` · `사용자 승인 / 외부 액션 필요` — 괄호 사족 금지)으로 마감한다. 다단계(`Part 1`, `Part 2`...)·교차 저장소 작업 시 최종 마감·교차 저장소 정리 작업을 앞선 파트 시작 프롬프트 본문에 `"완료 시 출력해 줘"` 식으로 숨기지 않고 해당 단계까지 전체 파트 수(`N`)에 포함·명시하며, 실행 후 확정 값(날짜·SHA 등)은 `<YYYY-MM-DD>` 같은 명시적 플레이스홀더로 채워 선행 의존성 유무와 함께 `Part 2`부터 `Part N / N`까지 모든 후속 파트를 대상 워크스페이스·3축 설정·복사 가능한 시작 프롬프트가 담긴 독립 **`#### [후속 파트 안내: Part k / N]`** 블록으로 처음부터 빠짐없이 출력한다. 별도 호스팅 저장소에서 주요 공개 마일스톤(도메인·호스팅 카탈로그·Phase 1B 공개 상태 등)을 라이브 배포한 뒤에는 공개 `ROADMAP.md` 상태 문구를 공개 오픈코어 경계 안에서 동기화하는 후속 파트를 누락하지 않는다(단건 공개 마일스톤은 완료 직후 1회, 연속 다건 배치는 개별 건마다 끼워 넣지 않고 배치 최종 완료 시점의 `Part N / N` 마감 블록으로 1회 일괄 동기화). 승인 대기 마감(커밋·푸시·CI·DEV.to 게시)은 초안 제시+현재 대화방 유지+1줄 승인으로 종결(3상태: `session-and-release-ops.md` §2).
4. **2단계 조건부 태그 게이트 & 7단계 E2E (Fail-Closed 6단계):**
   - `main`과 `vX.Y.Z` 동시 푸시 및 `gh release create` 우회 금지. **단일 조건부 승인 1회**로 Stage A(`git commit` + `git push origin main`) 후 `schedule` + `scripts/check_release_live.py --sha`(rate-limit/실패 `--log-failed` 1차 `gh`→2차 `browser`)로 원격 Ubuntu Linux CI 전 잡 `success` 확인 시에만 재승인 없이 Stage B(`git tag vX.Y.Z` + push) 실행(실패 시 Fail-Closed 중단).
   - 릴리스 보고에는 반드시 **7단계 E2E 배포 현황표**([`.agents/refs/session-and-release-ops.md`](.agents/refs/session-and-release-ops.md) §4, `vc-release-sync` Step 8)를 실측 근거로 기록하며, **6단계(`vericrate.dev` + `vericrate.pages.dev` 비-301 공존 & 공개 부분집합 패리티 + `gate.vericrate.dev` 헬스)가 `PENDING`이면 절대 E2E 완료로 닫지 않고** 형제 호스팅 저장소 폴더명·6단계 시작 프롬프트(`Part 1`)와 7단계 마감(`Part 2 / 2`)을 §4.3에 따라 처음부터 함께 출력한다.

---

## 5. 변경 유형별 검증 & 이중 감사 매트릭스

글로벌 `egm-*`를 중복 정의하지 않고 워크스페이스 `vc-verifier`(읽기+실행) · `vc-sentinel`(읽기 전용 보안/위생)과 조합한다.

| 변경 영역 | 필수 로컬 검증 / 스킬 | 독립 실행 | 이중 감사 조합 |
| :--- | :--- | :--- | :--- |
| `packages/cli/`, `schemas/`, `action.yml` | `scripts/vc_audit.py` + 직렬 3.15/3.12 `vc-verify-all` | `vc-verifier` | `vc-sentinel` + `egm-codebase-details` |
| `packs/<slug>/` | `vc-pack-author` + `check pack` + adversarial test | `vc-verifier` | `vc-sentinel` + `egm-codebase-details` |
| `registry/*.json` | `scripts/vc_audit.py` + schema 검증 + fallback parity | `vc-verifier` | `vc-sentinel` |
| `packages/mcp/`, `server.json`, `Dockerfile` | `scripts/vc_audit.py` + `test_mcp_server.mjs` + `npm.cmd pack` | `vc-verifier` | `vc-sentinel` + `egm-codebase-details` |
| 릴리스 / 버전 / `.github/workflows/` | `vc-release-sync` (`vc_audit.py` · `--verify-archives` · `check_release_live.py`) | `vc-verifier` | `vc-sentinel` + `egm-codebase-details` |
| 문서 / `scripts/` / `.agents/` | `scripts/vc_audit.py` + `test_agent_guard.mjs` + 직렬 unit tests | `vc-verifier` | `vc-sentinel` + `egm-codebase-details` |

---

## 6. On-Demand 문서 & 커스터마이징 라우팅

| 필요 시점 | 정본 경로 |
| :--- | :--- |
| `v0.3.6` 현황·마일스톤·우선순위·변경 이력 | [`ROADMAP.md`](ROADMAP.md) |
| 세션 3축 매트릭스·핸드오프·7단계 E2E 상세 참조 | [`.agents/refs/session-and-release-ops.md`](.agents/refs/session-and-release-ops.md) |
| 정규화·Tier 0 기술 규범 (공개 `docs/` 유일 정본) | [`docs/CANONICALIZATION.md`](docs/CANONICALIZATION.md) |
| 오프라인 거버넌스 감사 & 라이브 CI/릴리스 점검 | [`scripts/vc_audit.py`](scripts/vc_audit.py), [`scripts/check_release_live.py`](scripts/check_release_live.py) |
| 워크스페이스 스킬 (CI / 릴리스 / 팩 제작) | [`.agents/skills/vc-verify-all/SKILL.md`](.agents/skills/vc-verify-all/SKILL.md), [`.agents/skills/vc-release-sync/SKILL.md`](.agents/skills/vc-release-sync/SKILL.md), [`.agents/skills/vc-pack-author/SKILL.md`](.agents/skills/vc-pack-author/SKILL.md) |
| PreToolUse 가드 & 전용 서브에이전트 | [`.agents/hooks.json`](.agents/hooks.json), [`.agents/scripts/vericrate_guard.mjs`](.agents/scripts/vericrate_guard.mjs), [`.agents/agents/vc-sentinel.md`](.agents/agents/vc-sentinel.md), [`.agents/agents/vc-verifier.md`](.agents/agents/vc-verifier.md) |
