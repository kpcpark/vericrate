# VeriCrate — Project Constitution & Operating Rules (`AGENTS.md`)

본 저장소(VeriCrate 모노레포 루트)의 상시 운영 헌법이다. **완전 독립·클린룸 상업/오픈 인프라 프로젝트**로서 타 로컬 연구·비공개 저장소 및 외부 학술 프로젝트와 물리·코드·브랜딩 면에서 100% 격리한다.

---

## 1. 제품 정체성 & 핵심 아키텍처

- **브랜드:** **VeriCrate** (`vericrate`) — *The verified registry and package manager for formal specifications and audit-ready AI agent packs.*
- **Dual-Wing 단일 코어 (`VerifiedItem` v1, [`schemas/verified-item.schema.json`](schemas/verified-item.schema.json)):**
  - **Wing 1 (`/registry`):** Lean 4 · 형식 명세 · 라이브 인용 검증 레지스트리(기계 검증 + GitHub OIDC + Palomar 사전진단).
  - **Wing 2 (`/library`):** 즉시 장착형 검증 AI 매뉴얼·스킬 팩 — **Track A (기업 SOP 50%) + Track B (기술·검증 50%)**, 영어 시드 + 기여자 언어 자유(BCP-47).
  - **공통 진입 자석 (5-Mode CLI/Action):** ① AI 팩 보안·결정론적 검증(`pack`), ② 라이브 arXiv/CrossRef/DataCite 인용 감사(`citations`), ③ Lean/Palomar 정적 사전진단(`lean`), ④ Tier 2 커널·공리·OIDC(`lean-kernel`), ⑤ Tier 3 BYOK 의미 감사(`semantic`).
- **공개 최소 오픈코어 범위:** 본 저장소(`kpcpark/vericrate`, MIT)는 CLI(`packages/cli`), 읽기 전용 MCP 서버(`packages/mcp` + `catalog.fallback.json`), `schemas/`, GitHub Action(`action.yml`), 공개 29개 `/registry` + 12개 무료 `/library` 시드 팩을 포함한다. 호스팅 웹 앱(`https://vericrate.pages.dev`) 및 License Gate Worker(`https://vericrate-gate.kpcpark.workers.dev`)는 별도 배포 저장소에서 관리한다.

---

## 2. 불변 격리 · 보안 · 신뢰 경계 (Fail-Closed)

1. **100% 클린룸 격리 & 브랜딩 방화벽:**
   - 외부 비공개 저장소·도구·내부 워크플로우 용어·미공개 원고·개인 로컬 절대경로를 추적 파일·커밋·PR에 절대 복사·참조·노출 금지.
   - 공개 약력은 사실 기반(*"Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor"*)만 표기하며 대학·외부 조직 공식 제휴/보증 암시 금지.
   - 비공개 API 크롤링·상표 사칭 금지; 공개 MIT·Zenodo DOI·직접 제출물만 인덱싱.
2. **Tier 0 Safety Gate (모든 `/library` 팩 필수 · Fail-Closed):**
   - 정규화 **SHA-256(`bundle_sha256`) 불변 동결**, Tier 0 실패 시 `verify.py` 무실행.
   - AST/정규식으로 `subprocess`, `os.system`, `eval`, `exec`, 리플렉션(`getattr`/`__builtins__`/`importlib`), `.env`/SSH 읽기, 미선언 네트워크, 비허용 확장자(`.sh`/`.ps1`/`.js`/바이너리) 차단.
   - `SKILL.md` 숨은 유니코드(Bidi, Tag Block `U+E0000–E007F`, Variation Selectors) 및 NFKC 인젝션/유출 패턴 차단 + `permissions`(`network`, `shell`, `filesystem`, `secrets_access: false`) 공개.
3. **Public Spec / Gated Payload 분리:**
   - 문제 정의·방지 실패 유형·권한 카드·검증 영수증·설치 명령은 항상 공개하며, 본 오픈코어 저장소 및 공개 정적 출력에는 유료 번들(`tmp/*-bundle.json`, `"gated": true` 페이로드)을 절대 복사·커밋 금지한다(`vericrate_guard.mjs` Rule (b) 방어 유지).
4. **Zero Pay-to-Win & 스냅샷 영수증 불변:**
   - 유료 기능은 검증 합격 기준을 완화하지 않으며, 모든 배지·영수증은 `commit_sha`/`bundle_sha256` · `verified_at` · `engine_version`을 고정.
5. **시크릿·개인정보 위생:**
   - `.env`, `*.pem`, `*.key`, `*.p12`, 라이브 API 토큰, 개인 이메일 커밋 금지. Git `user.email`은 항상 `362097895+kpcpark@users.noreply.github.com` 유지. `.agents/local/`은 로컬 전용(gitignored)이며 `git add -f`·커밋 금지.

---

## 3. 로컬 실행 환경 & 자동화 원칙

- **OS / 셸:** Windows / Windows PowerShell 5.1(`&&`/`||` 대신 `;` 및 `$LASTEXITCODE` 확인; POSIX 플래그 가정 금지).
- **로컬 런타임:** `Node v26.13.0`, `uv 0.13.7`, `git 2.56.1` (단일 CPU, 16GB RAM, GPU 없음). 원격 CI는 Ubuntu Linux + Python 3.12 기준이므로 CLI/샌드박스 변경 시 `uv run --python 3.12 --no-project python` 교차 검증을 병행한다.
- **PowerShell 실행 규칙:** `npm.ps1`/`npx.ps1` 차단 환경이므로 반드시 **`npm.cmd`**, **`npx.cmd`** 및 **`uv run --no-project python`** 사용.
- **사용자 수동 확인 금지 & 승인 분리:** 구현·검증·빌드·원격 상태/로그 조회(GitHub Actions 실행 결과·실패 로그, GitHub Release, PyPI/npm/Official MCP Registry 실반영 여부)는 에이전트가 도구(`browser` 서브에이전트, CLI/API 등)로 100% 직접 완료하며, **사용자에게 수동 확인·URL 열람·로그 복사를 절대 요청하지 않는다.** 사용자에게 요청할 수 있는 항목은 오직 **비가역·외부 쓰기 승인(`git commit`/`git push`/`git tag`/원격 배포 트리거)** 및 **도구로 대체 불가한 외부 액션(OAuth 로그인·계정 등록·결제·CAPTCHA)**으로 엄격히 분리한다. 순수 질문/검토 요청 시 파일 미수정.
- **비동기 외부 소통 & 한국어 응답:** 외부 문서·이슈에 미승인 실시간 미팅 제안 금지; 사용자 보고·요약·핸드오프는 **한국어**.

---

## 4. 작업 모드 & 세션 운영 규율

### 4.1 작업별 3축 선택 매트릭스 (대화방 · 모델 선택기 · 슬래시 명령)

하단 **모델 선택기(`Standalone` vs `Orchestrator`)**와 입력창 **슬래시 명령(`/boost` 등)**은 서로 독립된 별도 축이므로 반드시 분리해 안내한다.

| 작업 유형 | 대화방 | 모델 선택기 | 슬래시 명령 | 활용 스킬 / 에이전트 |
| :--- | :---: | :--- | :---: | :--- |
| 단일 파일 수정, 문서 정리, 단순 질의 | 상황에 따라 | **Standalone** *(단일 모델 직접 선택, Low/Medium)* | 없음 | 직접 처리 |
| 다중 패키지 기능, 신규 팩, 릴리스 동기화 | **새 대화방** | **Orchestrator** *(Planner + Executor 자동 협업)* | 없음 | `vc-verify-all` / `vc-pack-author` / `vc-release-sync` + `vc-verifier` + `vc-sentinel` |
| 보안 경계 변경, Tier 0/AST·OIDC·릴리스 아키텍처, 대규모 감사 | **새 대화방** | **Standalone** *(상위 단일 모델 High/Extra 권장; 속도·토큰 우선 시 Orchestrator)* | **`/boost`** *(권장)* | `vc-sentinel` + `vc-verifier` + 글로벌 `egm-*` 병렬 감사 |

### 4.2 1-Task-Per-Chat & 종료 핸드오프

- **1채팅 = 1완료 작업 단위:** 독립 후속 작업은 **새 대화방**으로 분리하고, 같은 작업의 즉각적 보완·재시도만 **현재 대화방 유지**한다(장기 대화 시 `/compact` 권장).
- **단일 확정 안내:** `[다음 단계 안내]`의 **대화방 · 모델 선택기 · 슬래시 명령**은 `'또는'`/`|` 병기 없이 작업 성격에 맞는 **단일 권장값 1개만 확정** 제시한다.
- **타 저장소 전환 안내 (클린룸 준수):** 별도 호스팅 저장소 등 타 저장소 전환이 필요할 때는 **채팅 응답 시점에만** 형제 워크스페이스 폴더를 읽기 전용으로 확인해 사용자가 열어야 할 폴더명을 채팅 `[다음 단계 안내]`에 명시한다(추적 파일·커밋에는 비공개 저장소명·로컬 절대경로 기록 금지).
- 완료 시 변경·검증 요약을 간결히 보고한 뒤 아래 블록으로 마감한다(**대화방 · 모델 선택기 · 슬래시 명령 · 스킬을 절대 한 칸에 합치지 않는다**):

```markdown
### [다음 단계 안내]
- **추천 다음 작업:** <1문장>
- **대상 워크스페이스:** <현재 워크스페이스 유지 또는 채팅 시점 읽기 전용으로 확인한 형제 폴더명>
- **대화방:** <새 대화방 / 현재 대화방 유지 중 1개 확정> *(이유 1구절)*
- **모델 선택기:** <Standalone (사고 수준 1개) / Orchestrator 중 1개 확정 — 병기 금지>
- **슬래시 명령:** <없음 (일반 입력) / /boost / /plan / /compact / /goal 중 1개 확정 — 병기 금지>
- **활용 스킬 / 에이전트:** <없음 또는 `스킬/에이전트명`>
- **시작 프롬프트:** `<슬래시 명령 포함 시 그대로 복사-붙여넣기 가능한 1~3문장>`
- **사용자 승인 / 외부 액션 필요:** <없음 / 커밋·푸시·조건부 태그 승인 / OAuth·결제 등 외부 클릭 중 해당 항목> *(수동 확인·로그 복사 요청 금지)*
```

### 4.3 15분 1:1 서브에이전트 워치독 & 4-Retry Anti-Loop

- **15분 1:1 워치독:** 장기 서브에이전트 호출 시 `schedule`(`DurationSeconds: 900`, `TimerCondition: "<subagent-id>"`)을 1:1로 걸어 교착을 감지한다. 만료 시 `manage_subagents` 점검 후 1회 안내 또는 중단·보고한다.
- **4-Retry Anti-Loop 브레이크:** 동일 오류(테스트·빌드·도구·가드)가 연속 **4회** 시도 후 미해결이면 즉시 중단하고 ① 원인 가설, ② 시도한 수정, ③ 최소 재현 로그, ④ 선택지를 정리해 에스컬레이션한다.

### 4.4 원격 CI · 릴리스 자율 검증 및 2단계 태그 게이트

1. **단일 조건부 승인 2단계 태그 게이트 (`main` Linux CI 통과 후 태그):**
   - `vX.Y.Z` 릴리스 시 `main`과 `vX.Y.Z` 태그를 동시 푸시하지 않는다.
   - 로컬 검증 완료 후 사용자에게 **단일 조건부 승인 1회**만 요청한다: *"`git commit` 및 `git push origin main` 후 원격 Ubuntu Linux CI(`VeriCrate CI` 및 변경 해당 시 `VeriCrate Tier 2 Lean 4 & OIDC Showcase`) 전 잡이 `success`로 확인된 경우에만 `vX.Y.Z` 태그를 생성·푸시"*.
   - **Stage A:** 승인 수령 후 먼저 `git commit` + `git push origin main`만 실행한다(태그 미생성).
   - **Stage B:** 원격 `main` Linux CI 전 잡 통과를 에이전트가 직접 확인한 직후 추가 재승인 없이 `git tag vX.Y.Z` + `git push origin vX.Y.Z`를 실행한다. 하나라도 실패하면 태그 생성·푸시를 즉시 중단(Fail-Closed)하고 `browser` 서브에이전트로 실패 로그를 직접 확보·진단·수정한다.
2. **`schedule` 기반 푸시 후 원격 완료 확인:**
   - `git push origin main` 또는 `git push origin vX.Y.Z` 실행 직후 셸 `sleep` 폴링 대신 **`schedule` 도구(1회성 타이머: `main` CI 90~180초, 릴리스 4채널 180~300초)**를 예약하고 턴을 종료한다.
   - 타이머 기상 시 에이전트가 직접 원격 GitHub Actions 결과(`browser` 서브에이전트 등) 및 릴리스 채널 실반영(GitHub Release · PyPI · npm · Official MCP Registry)을 조회한다. `queued`/`in_progress`이면 짧은 추가 `schedule`로 재확인(최대 4회)하며, 실패 시 즉시 `browser` 서브에이전트로 실패 로그 원문을 확보해 원인을 진단한다.
3. **릴리스 7단계 E2E 배포 현황표 (필수 보고 형식):**
   - 모든 릴리스 준비·진행·완료 보고에는 아래 7단계 표를 필수 포함하고, 에이전트가 직접 확인한 실측 근거(테스트 수 · 커밋 SHA · Actions Run/Job 결과 · 공개 레지스트리 및 웹 호스팅 조회 결과 · 라이브 스모크 결과)만 기록한다(미확인 추측 금지):

| 단계 | 검증 · 배포 게이트 | 상태 | 확인 근거 (실측 / 링크) |
| :---: | :--- | :---: | :--- |
| **1단계** | 로컬 검증 (`vc-verify-all` · Python 3.12 교차 · 6파일/7필드 · 드라이런 · 이중 감사) | `PASS / FAIL / PENDING` | 테스트 수 · 패리티 · 감사 결과 |
| **2단계** | `main` 푸시 & 원격 Ubuntu Linux CI (`VeriCrate CI` + 해당 시 `Tier 2 Showcase`) | `PASS / FAIL / PENDING` | 커밋 SHA · Actions 잡 결과 |
| **3단계** | `vX.Y.Z` 태그 푸시 & `VeriCrate Release` (`build-and-release` · GitHub Release) | `PASS / FAIL / PENDING / BLOCKED` | 태그 · Release URL · 4아카이브+SHA256SUMS |
| **4단계** | 패키지 레지스트리 배포 (**PyPI** `vericrate` + **npm** `vericrate`, `@vericrate/mcp`) | `LIVE / SKIPPED / FAIL / PENDING` | PyPI/npm 실조회 버전 (OIDC/토큰 모드) |
| **5단계** | **Official MCP Registry** (`io.github.kpcpark/vericrate`) | `LIVE / SKIPPED / FAIL / PENDING` | MCP Registry 실조회 버전 |
| **6단계** | 웹 호스팅 동기화 (`vericrate.pages.dev/catalog.json` `engine_version == vericrate-cli/X.Y.Z` & `og-card.png` HTTP 200) | `LIVE / FAIL / PENDING` | 실조회 `engine_version` · fallback 의미 패리티 · `og-card.png` 해상도 |
| **7단계** | 라이브 스모크 (`uvx` · `npx` · `@vericrate/mcp`) & 문서 §6 `[PASS]` 마감 | `PASS / FAIL / PENDING` | 클린 `%TEMP%` 실측 결과 · `LAUNCH_KIT.md` §6 마감 · E2E 결론 |

   - **6단계 미완료 시 E2E 종료 금지 (Fail-Closed):** 5단계가 완료되어도 **6단계가 `PENDING`이면 절대 E2E 완료로 닫지 않는다.** 이 경우 채팅 응답 시점에 형제 워크스페이스 폴더를 읽기 전용으로 확인해 `[다음 단계 안내]`에 호스팅 저장소 폴더명과 6단계 시작 프롬프트를 자동 출력한다.

---

## 5. 변경 유형별 검증 & 이중 감사 매트릭스

글로벌 `egm-*`를 중복 정의하지 않고 워크스페이스 `vc-verifier`(읽기+실행) · `vc-sentinel`(읽기 전용 보안/위생)과 조합한다.

| 변경 영역 | 필수 로컬 검증 / 스킬 | 독립 실행 | 이중 감사 조합 |
| :--- | :--- | :--- | :--- |
| `packages/cli/`, `schemas/`, `action.yml` | `vc-verify-all` (Python unittest + schema + `build-catalog` ↔ `catalog.fallback.json` parity) | `vc-verifier` | `vc-sentinel` + `egm-codebase-details` |
| `packs/<slug>/` | `vc-pack-author` + `check pack` + adversarial test | `vc-verifier` | `vc-sentinel` + `egm-codebase-details` |
| `registry/*.json` | schema 검증 + `build-catalog` ↔ `catalog.fallback.json` parity + clean-room 점검 | `vc-verifier` | `vc-sentinel` |
| `packages/mcp/`, `server.json`, `Dockerfile` | `node --test tests/test_mcp_server.mjs` + `npm.cmd pack --dry-run` | `vc-verifier` | `vc-sentinel` + `egm-codebase-details` |
| 릴리스 / 버전 / `.github/workflows/` | `vc-release-sync` (6파일/7필드 + fallback parity + dry-run) | `vc-verifier` | `vc-sentinel` + `egm-codebase-details` |
| 문서 / `.agents/` 커스터마이징 | `node --test tests/test_agent_guard.mjs` + clean-room | `vc-verifier` | `egm-codebase-details` (+ `egm-zoom-out`) |

---

## 6. On-Demand 문서 & 커스터마이징 라우팅

| 필요 시점 | 정본 경로 |
| :--- | :--- |
| `v0.3.0` 현황·마일스톤·우선순위·최근 변경 | [`ROADMAP.md`](ROADMAP.md) |
| 초기 아키텍처 & Dual-Wing 설계 정본 | [`docs/PHASE0_BLUEPRINT.md`](docs/PHASE0_BLUEPRINT.md) |
| `bundle_sha256` 정규화 & Tier 0 규격 | [`docs/CANONICALIZATION.md`](docs/CANONICALIZATION.md) |
| 배포 체크리스트 & 29개 `/registry` 배지 | [`docs/PHASE1A_DISTRIBUTION.md`](docs/PHASE1A_DISTRIBUTION.md) |
| 비동기 런치 초안 & 실측 수치 스냅샷 | [`docs/LAUNCH_KIT.md`](docs/LAUNCH_KIT.md) |
| 워크스페이스 스킬 (CI / 릴리스 / 팩 제작) | [`.agents/skills/vc-verify-all/SKILL.md`](.agents/skills/vc-verify-all/SKILL.md), [`.agents/skills/vc-release-sync/SKILL.md`](.agents/skills/vc-release-sync/SKILL.md), [`.agents/skills/vc-pack-author/SKILL.md`](.agents/skills/vc-pack-author/SKILL.md) |
| PreToolUse 가드 & 전용 서브에이전트 | [`.agents/hooks.json`](.agents/hooks.json), [`.agents/scripts/vericrate_guard.mjs`](.agents/scripts/vericrate_guard.mjs), [`.agents/agents/vc-sentinel.md`](.agents/agents/vc-sentinel.md), [`.agents/agents/vc-verifier.md`](.agents/agents/vc-verifier.md) |
