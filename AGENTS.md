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
- **로컬 런타임:** `Node v26.13.0`, `uv 0.13.7`, `git 2.56.1` (단일 CPU, 16GB RAM, GPU 없음).
- **PowerShell 실행 규칙:** `npm.ps1`/`npx.ps1` 차단 환경이므로 반드시 **`npm.cmd`**, **`npx.cmd`** 및 **`uv run --no-project python`** 사용.
- **최소 수동 작업 & 읽기 전용 우선:** 구현·검증·빌드는 자율 완료하고 OAuth·외부 등록/결제 클릭만 사용자 위임. 순수 질문/검토 요청 시 파일 미수정.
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
- 완료 시 변경·검증 요약을 간결히 보고한 뒤 아래 블록으로 마감한다(**대화방 · 모델 선택기 · 슬래시 명령 · 스킬을 절대 한 칸에 합치지 않는다**):

```markdown
### [다음 단계 안내]
- **추천 다음 작업:** <1문장>
- **대화방:** <새 대화방 | 현재 대화방 유지> *(이유 1구절)*
- **모델 선택기:** <Standalone (권장 사고 수준: Low/Medium/High/Extra) | Orchestrator>
- **슬래시 명령:** <없음 (일반 입력) | /boost | /plan | /compact | /goal>
- **활용 스킬 / 에이전트:** <없음 또는 `스킬/에이전트명`>
- **시작 프롬프트:** `<슬래시 명령 포함 시 그대로 복사-붙여넣기 가능한 1~3문장>`
- **사용자 수동 확인/승인 필요:** <없음 또는 커밋/푸시/외부 클릭 항목>
```

### 4.3 15분 1:1 서브에이전트 워치독 & 4-Retry Anti-Loop

- **15분 1:1 워치독:** 장기 서브에이전트 호출 시 `schedule`(`DurationSeconds: 900`, `TimerCondition: "<subagent-id>"`)을 1:1로 걸어 교착을 감지한다. 만료 시 `manage_subagents` 점검 후 1회 안내 또는 중단·보고한다.
- **4-Retry Anti-Loop 브레이크:** 동일 오류(테스트·빌드·도구·가드)가 연속 **4회** 시도 후 미해결이면 즉시 중단하고 ① 원인 가설, ② 시도한 수정, ③ 최소 재현 로그, ④ 선택지를 정리해 에스컬레이션한다.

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
