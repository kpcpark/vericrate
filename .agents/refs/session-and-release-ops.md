# VeriCrate Session, Handoff & Release Operations Reference (`.agents/refs/session-and-release-ops.md`)

`AGENTS.md`의 핵심 불변 규율에 대한 상세 템플릿·매트릭스·운영 절차 정본이다(공개 사용자 문서 `docs/`와 분리된 에이전트 내부 참조 문서).

---

## 1. 작업별 3축 선택 매트릭스 (대화방 · 모델 선택기 · 슬래시 명령)

하단 **모델 선택기(`Standalone` vs `Orchestrator`)**와 입력창 **슬래시 명령(`/boost` 등)**은 서로 독립된 별도 축이므로 반드시 분리해 안내한다.

| 작업 유형 | 대화방 | 모델 선택기 | 슬래시 명령 | 활용 스킬 / 에이전트 |
| :--- | :---: | :--- | :---: | :--- |
| 단일 파일 수정, 문서 정리, 단순 질의 | 상황에 따라 | **Standalone** *(단일 모델 직접 선택, Low/Medium)* | 없음 | 직접 처리 |
| 다중 패키지 기능, 신규 팩, 릴리스 동기화 | **새 대화방** | **Orchestrator** *(Planner + Executor 자동 협업)* | 없음 | `vc-verify-all` / `vc-pack-author` / `vc-release-sync` + `vc-verifier` + `vc-sentinel` |
| 보안 경계 변경, Tier 0/AST·OIDC·릴리스 아키텍처, 대규모 감사 | **새 대화방** | **Standalone** *(상위 단일 모델 High/Extra 권장; 속도·토큰 우선 시 Orchestrator)* | **`/boost`** *(권장)* | Pre-Code `egm-design` -> `vc-sentinel` + `vc-verifier` + `egm-codebase-details` |

---

## 2. 종료 핸드오프 템플릿 (`[다음 단계 안내]`)

- **1채팅 = 1완료 작업 단위:** 독립 후속 작업은 **새 대화방**으로 분리하고, 같은 작업의 즉각적 보완·재시도만 **현재 대화방 유지**(장기 대화 시 `/compact` 권장).
- **단일 확정 안내:** **대화방 · 모델 선택기 · 슬래시 명령**은 `'또는'`/`|` 병기 없이 작업 성격에 맞는 **단일 권장값 1개만 확정** 제시하며, 4개 축(대화방·모델 선택기·슬래시 명령·스킬)을 절대 한 칸에 합치지 않는다.
- **`사용자 승인 / 외부 액션 필요` 칸 괄호 사족 금지:** 해당 칸에는 실제 필요한 승인·외부 액션(또는 `없음`)만 간결히 표기하며 `*(수동 확인·로그 복사 요청 금지)*` 같은 규칙 되풀이·괄호 사족을 붙이지 않는다(수동 확인·로그 복사 요청 금지는 `AGENTS.md` §3 상시 규율로 적용).
- **타 저장소 전환 안내 (클린룸 준수):** 별도 호스팅 저장소 등 타 저장소 전환이 필요할 때는 **채팅 응답 시점에만** 형제 워크스페이스 폴더를 읽기 전용으로 확인해 사용자가 열어야 할 폴더명을 채팅 `[다음 단계 안내]`에 명시한다(추적 파일·커밋에는 비공개 저장소명·로컬 절대경로 기록 금지).
- **다단계(`Part 1`, `Part 2`...)·교차 저장소 후속 파트 전량 사전 출력 (숨김 금지):** 전체 작업이 2개 이상의 파트 또는 교차 저장소에 걸칠 때는 최종 마감이나 교차 저장소 정리 작업을 앞선 파트의 `시작 프롬프트` 본문 안에 `"완료 시 출력해 줘"` 식으로 숨겨 묻어 두는 행위를 **금지**한다. 해당 최종 마감·정리 단계까지 **전체 파트 수(`N`)에 포함**하고 실행 후 확정되는 값(날짜·커밋 SHA·태그·버전 등)은 `<YYYY-MM-DD>`, `<COMMIT_SHA>` 같은 **명시적 플레이스홀더**로 채워, `### [다음 단계 안내]`에 총 파트 수(`N`)와 선행 의존성 유무(선행 완료 필수 vs 독립 실행 가능)를 명시한 뒤 **`Part 2`부터 `Part N / N`까지 모든 단계**를 작업 요약·선행 의존성·대상 워크스페이스·3축 설정·활용 스킬/에이전트·복사 가능한 시작 프롬프트·사용자 승인/외부 액션(괄호 사족 금지)이 담긴 독립 **`#### [후속 파트 안내: Part k / N]`** 블록으로 처음부터 빠짐없이 출력한다.
- **복사-붙여넣기용 인계·다줄 프롬프트 평문 `text` 코드블록 출력 (스타일 예외 우선):** `[선행→후속 교차검증 인계]` 및 2줄 이상의 복사-붙여넣기용 실행 프롬프트·인계 블록은 마크다운 볼드(`**`), 중첩 불릿 렌더링, HTML 줄바꿈, 파일 클릭 링크(`[name](file:///...)`) 없이 **단일 평문 `text` 펜스 코드블록**(```` ```text ... ``` ````)으로 출력한다(클릭 가능한 `file://` 링크는 코드블록 바깥 본문에만 표기). 단일 행 `시작 프롬프트`는 기존 인라인 백틱(`` `<...>` ``)을 유지한다.
- **호스팅 라이브 배포 후 공개 `ROADMAP.md` 동기화 (단건 직후 1회 / 연속 배치 최종 `Part N / N` 1회 일괄):** 별도 호스팅 저장소에서 주요 공개 마일스톤(도메인 전환·호스팅 카탈로그 갱신·Phase 1B 공개 상태 변경 등)을 라이브 배포한 뒤에는 공개 `ROADMAP.md` 상태 문구를 공개 오픈코어 경계 안에서(비공개 저장소명·체크아웃 URL·내부 가격 계획·로컬 절대경로 0건) 동기화하는 독립 후속 파트를 반드시 포함한다. **단건 공개 마일스톤**은 해당 배포 완료 직후 1회 동기화하고, **연속 다건 배치**(예: 복수 항목 순차 배포)는 개별 건마다 끼워 넣지 않고 **배치 최종 완료 시점의 `Part N / N` 마감 블록으로 1회 일괄 동기화**한다.

### `[다음 단계 안내]` 3상태 분기 & `Same-Chat Closeout` 규칙

| 상태 | 적용 시점 | 필수 규칙 |
| :--- | :--- | :--- |
| **① 승인 대기 마감 (`Same-Chat Closeout`)** | 로컬 구현·검증·감사가 끝나고 **비가역 외부 쓰기 승인 1건**만 남은 상태 (예: `main` 커밋·푸시·원격 Linux CI 확인, 2단계 조건부 태그 게이트, 또는 `vc_audit.py --check-devto-draft` + `vc-sentinel` 모두 `PASS`한 DEV.to 새 글·수정·댓글·대댓글의 방식 ① `browser` 직접 게시) | **(1) 본문 초안 제시 필수:** 커밋 메시지 초안 또는 DEV.to 최종 발신 본문을 응답 본문에 그대로 제시한다(수동 복붙 요구 금지).<br>**(2) `대화방: 현재 대화방 유지` 고정:** 승인 대기 마감을 새 대화방으로 분리하지 않는다.<br>**(3) 1줄 승인문:** `시작 프롬프트`에는 그대로 답장 가능한 간결한 **1줄 승인문**만 넣는다.<br>**(4) 파생 작업 조기 분리 금지:** 승인·실행·원격 확인(Linux CI 통과 또는 DEV.to 공개 API 확인)이 종결되기 전에 후속 파생 코드 구현이나 별도 작업을 새 대화방으로 조기 분리하지 않는다. *(단, 2개 이상 파트·교차 저장소 작업의 `Part k / N` 전량 사전 출력 불변식은 그대로 보존하며, 현재 파트가 승인 대기 마감이면 현재 파트를 같은 대화방에서 1줄 승인으로 마감한 뒤 후속 `Part k / N`을 진행한다.)* |
| **② 완전 종결 (`All-Clean`)** | 현재 작업의 외부 반영·원격 검증까지 모두 완료되었거나 `vc-ops-check` 5개 표면이 전부 정상(`미배포 공개 커밋 0건` 포함)이어서 즉시 이어질 독립 작업이 없는 상태 | `추천 다음 작업: 없음 (현재 작업 완료 / 전 표면 정상)`, `대화방: 현재 대화방 유지 (추가 작업 없음)`, `시작 프롬프트: 없음`, `사용자 승인 / 외부 액션 필요: 없음`으로 마감하고 불필요한 새 대화방 프롬프트를 생략한다. *(실제 독립 후속 작업이 존재할 때만 `새 대화방` + 단일 확정 3축 + 시작 프롬프트를 제시한다.)* |
| **③ 단순 질의 (`Read-Only Q&A`)** | 파일 수정·외부 쓰기가 없는 순수 질문·설계 검토 응답 | 즉각적 후속 질의는 `현재 대화방 유지`로 안내하고, 실제 구현·다중 패키지 작업으로 전환할 때만 `새 대화방` + 단일 확정 3축을 제시한다. |

```markdown
### [다음 단계 안내]
- **추천 다음 작업:** <1문장 — 다단계·교차 저장소 작업 시 최종 마감까지 포함한 총 파트 수(예: 총 N파트 중 Part 1) 및 선행 의존성 유무 명시>
- **대상 워크스페이스:** <현재 워크스페이스 유지 또는 채팅 시점 읽기 전용으로 확인한 형제 폴더명>
- **대화방:** <새 대화방 / 현재 대화방 유지 중 1개 확정> *(이유 1구절)*
- **모델 선택기:** <Standalone (사고 수준 1개) / Orchestrator 중 1개 확정 — 병기 금지>
- **슬래시 명령:** <없음 (일반 입력) / /boost / /plan / /compact / /goal 중 1개 확정 — 병기 금지>
- **활용 스킬 / 에이전트:** <없음 또는 `스킬/에이전트명`>
- **시작 프롬프트:** `<슬래시 명령 포함 시 그대로 복사-붙여넣기 가능한 1~3문장 — 후속·마감 파트를 본문에 숨기지 않음>`
- **사용자 승인 / 외부 액션 필요:** <없음 / 커밋·푸시·조건부 태그 승인 / OAuth·결제 등 외부 클릭 중 해당 항목 — 괄호 사족 금지>
```

다단계(`N >= 2`)·교차 저장소 작업인 경우 위 블록 직후에 `Part 2`부터 최종 마감 `Part N / N`까지 각 파트별로 아래 독립 블록을 처음부터 빠짐없이 출력한다:

```markdown
#### [후속 파트 안내: Part k / N]
- **작업 요약:** <1문장>
- **선행 의존성:** <선행 파트(예: Part k-1 또는 Part 1~k-1) 완료 후 실행 / 독립 실행 가능 중 1개 확정>
- **대상 워크스페이스:** <현재 워크스페이스 유지 또는 채팅 시점 읽기 전용으로 확인한 형제 폴더명>
- **대화방:** <새 대화방 / Part k-1 대화방 유지 중 1개 확정>
- **모델 선택기:** <Standalone (사고 수준 1개) / Orchestrator 중 1개 확정 — 병기 금지>
- **슬래시 명령:** <없음 (일반 입력) / /boost / /plan / /compact / /goal 중 1개 확정 — 병기 금지>
- **활용 스킬 / 에이전트:** <없음 또는 `스킬/에이전트명`>
- **시작 프롬프트:** `<슬래시 명령 포함 시 그대로 복사-붙여넣기 가능한 1~3문장 — 후속·마감 파트 본문 숨김 금지, 실행 후 확정 값은 <YYYY-MM-DD>·<COMMIT_SHA> 등 명시적 플레이스홀더 사용>`
- **사용자 승인 / 외부 액션 필요:** <없음 또는 실제 승인·외부 액션 항목 — 괄호 사족 금지>
```

---

## 3. Pre-Code 설계 검토 · 감사 상한 · 워치독 · Anti-Loop 절차

1. **Pre-Code `egm-design` 검토 트리거:**
   - **적용 대상(4가지 중 하나 이상 해당 시 코드 작성 전 1회 호출):** ① 보안 경계 변경(Tier 0/AST/PreToolUse 가드/OIDC 워크플로우), ② 샌드박스·암호화·서명 변경(`sandbox_runner.py`, `catalog_signing.py`, `hashing.py`, `receipt_store.py`), ③ 신규 CLI 모드 추가, ④ 3개 이상 파일에 걸친 아키텍처·거버넌스 변경.
   - **생략 대상:** 단순 버그수정, 단일 파일 편집, 문서 정리, 순수 질의.
2. **최대 2라운드 감사 상한 (Max 2-Round Audit Cap):**
   - Round 1 독립 감사(`vc-verifier` + `vc-sentinel` + `egm-codebase-details`) -> 모든 Blocker/Major/Medium 지적 수정 -> Round 2 최종 재검증으로 종료한다.
   - Round 2 이후에도 잔여 결함이 해소되지 않으면 무제한 재감사를 돌리지 않고 원인·재현·선택지를 사용자에게 에스컬레이션한다.
3. **15분 1:1 서브에이전트 워치독 & 2회 만료 상한:**
   - 장기 서브에이전트 호출 시 `schedule`(`DurationSeconds: 900`, `TimerCondition: "<subagent-id>"`)을 1:1로 설정한다.
   - 1차 만료 시 `manage_subagents`로 상태 점검 후 진행 중이면 1회만 추가 연장 가능하다. **2회 만료 초과 시 무조건 재장전(blind re-arming) 금지** — 즉시 작업을 중단·분할하거나 범위를 재검토해 보고한다.
4. **4-Retry Anti-Loop 브레이크:**
   - 동일 오류(테스트·빌드·도구·가드)가 연속 **4회** 시도 후 미해결이면 즉시 중단하고 ① 원인 가설, ② 시도한 수정, ③ 최소 재현 로그, ④ 선택지를 정리해 에스컬레이션한다.

---

## 4. 원격 CI · 2단계 조건부 태그 게이트 & 7단계 E2E 배포 현황표

1. **단일 조건부 승인 2단계 태그 게이트 (`main` Linux CI 통과 후 태그):**
   - `vX.Y.Z` 릴리스 시 `main`과 `vX.Y.Z` 태그를 동시 푸시하지 않으며, **`gh release create`로 2단계 태그 게이트(또는 `.github/workflows/release.yml` 자동 릴리스 파이프라인)를 우회하는 행위를 금지**한다.
   - 로컬 검증 완료 후 사용자에게 **단일 조건부 승인 1회**만 요청한다: *"`git commit` 및 `git push origin main` 후 원격 Ubuntu Linux CI(`VeriCrate CI` 및 변경 해당 시 `VeriCrate Tier 2 Lean 4 & OIDC Showcase`) 전 잡이 `success`로 확인된 경우에만 `vX.Y.Z` 태그를 생성·푸시"*.
   - **Stage A:** 승인 수령 후 먼저 `git commit` + `git push origin main`만 실행(태그 미생성).
   - **Stage B:** 원격 `main` Linux CI 전 잡 통과를 직접 확인한 직후 추가 재승인 없이 `git tag vX.Y.Z` + `git push origin vX.Y.Z` 실행. 하나라도 실패하면 태그 생성·푸시를 즉시 중단(Fail-Closed)하고 **1차 GitHub 플러그인 `gh` CLI**(`gh run view <run-id> -R kpcpark/vericrate --log-failed | Select-Object -Last 200`, 일반 `git`과 별도 명령 실행)로 실패 로그 원문을 확보하며, `gh` 사용 불가(OAuth 만료, `blob.core.windows.net` 로그 스토리지 샌드박스 차단 등) 시 즉시 **2차 `browser` 서브에이전트**로 폴백해 진단·수정한다.
2. **`schedule` + `scripts/check_release_live.py` 기반 원격 완료 확인 & 도구 폴백/진단 규율:**
   - `git push origin main` 또는 `git push origin vX.Y.Z` 직후 셸 `sleep` 폴링 대신 `schedule` 1회성 타이머(`main` CI 90~180초, 릴리스 4채널 180~300초)를 예약하고 턴을 종료한다.
   - 타이머 기상 시 먼저 `uv run --no-project python scripts/check_release_live.py --sha <SHA>` (또는 `--version X.Y.Z`)로 읽기 전용 공개 API 상태(8-호스트 화이트리스트·제로 시크릿)를 조회한다(`queued`/`in_progress`이면 짧은 추가 `schedule` 재확인 최대 4회).
   - **채널별 폴백 · 진단 레인 분리:**
     - **GitHub 표면 (Stage 2 CI · Stage 3 Release · `--check-inbox` · `--check-registry-candidates`):** GitHub API 403/429 rate-limit 또는 실패 잡 로그(`--log-failed`) 확인 시 **1차 폴백**으로 인증된 GitHub 플러그인 `gh` CLI(읽기 전용: 예: `gh run list -R <owner>/<repo> --commit <40-hex-SHA>`, `gh run view <run-id> -R <owner>/<repo> --log-failed | Select-Object -Last 200`, `gh release view vX.Y.Z -R kpcpark/vericrate`)를 사용한다(데스크톱 Windows에서는 `github` 스킬 안내에 따라 플러그인 런처 `& "<github-skill-dir>\scripts\gh.cmd"`를 동적 경로로 호출하며 추적 파일에 개인 절대경로 하드코딩 금지; 원격 에이전트는 `gh` 직접 실행; `gh run list --commit`은 40자리 전체 SHA 필요; 읽기 전용 `gh api`는 `-f`/`-F` 전달 시 `-X GET` 미지정으로 인한 암묵적 `POST` 전환을 막기 위해 URL 쿼리 또는 명시적 `-X GET`만 사용; `--check-inbox`는 `body` 제외·`gh issue/pr view` 금지, `--check-registry-candidates`는 `--visibility public --source --no-archived --limit 500` + 로컬 `isPrivate is False` fail-closed 필터 필수 — 상세 `vc-ops-check/SKILL.md` Step 2). `gh` 사용 불가(OAuth 만료/401, `blob.core.windows.net` 샌드박스 차단 등) 시 즉시 **2차 폴백**으로 `browser` 서브에이전트를 사용한다.
     - **비-GitHub 레지스트리 · DEV.to 표면 (Stage 4 PyPI/npm · Stage 5 Official MCP Registry · Surface ② DEV.to):** 장애·차단 시 `browser` 서브에이전트로 직접 폴백한다(`check_release_live.py` 8-호스트 화이트리스트 불변).
     - **Stage 6 · Surface ⑤ 듀얼 도메인 웹·게이트 표면:** 정상 HTTP 200 비-301 공존 · `/catalog.json` 원시 바이트·공개 부분집합 패리티 · `/og-card.png` · Gate `/health` 검증은 **`scripts/check_release_live.py`를 유지**한다. 비정상 301/302 리디렉션 · DNS 불일치 · Pages/Workers 5xx 또는 라우팅 장애 진단 시에만 **Cloudflare MCP(`cloudflare_cloudflare`) 읽기 전용**을 다음 4원칙으로 활용한다: (1) 전용 읽기 도구 `dns_records` 우선 호출, (2) `execute`는 `cloudflare.request({ method: "GET", ... })`만 허용(`POST`/`PUT`/`PATCH`/`DELETE`·변경 `fetch()`·미승인 GraphQL `POST` 금지)하며 `truncate: true`와 최소 필드 프로젝션(`source.config.repo_name`·`env_vars`·토큰·이메일 제거) 강제, (3) 민감·비공개·PII 조회 엔드포인트(Pages `upload-token`, `pages/projects/{name}` 원시 `source`/`env_vars`, Workers 스크립트 소스 다운로드, KV/R2 값 조회, Email Routing 포워딩 주소) 호출 금지, (4) Cloudflare `account_id`, `zone_id`, 비공개 저장소/프로젝트명, Worker 소스, 포워딩 이메일의 추적 파일·커밋·PR·DEV.to 초안 영속화 금지.
   - **`gh` · Cloudflare MCP 보안 및 승인 불변 규칙:**
     - `gh`와 일반 `git` 명령을 단일 셸 줄에서 체이닝(`;`, `&&`, `||`, `|`) 금지 — 반드시 별도 명령으로 분리 실행한다.
     - `gh auth setup-git` 실행 및 `gh auth token` / `GH_TOKEN` 출력·로깅 금지.
     - `gh release create`로 2단계 태그 게이트 우회 금지.
     - 모든 `gh` 쓰기 명령(PR·이슈 작성/댓글/머지/라벨, 릴리스 생성, 워크플로우 재실행 등)과 Cloudflare MCP `execute` 쓰기(`POST`/`PUT`/`PATCH`/`DELETE`)는 실행 전 **사용자 명시적 사전 승인 필수**.
3. **릴리스 7단계 E2E 배포 현황표 (필수 보고 형식):**
   - 모든 릴리스 준비·진행·완료 보고에 아래 7단계 표를 포함하며, 에이전트가 직접 확인한 실측 근거만 기록한다(미확인 추측 금지):

| 단계 | 검증 · 배포 게이트 | 상태 | 확인 근거 (실측 / 링크) |
| :---: | :--- | :---: | :--- |
| **1단계** | 로컬 검증 (`scripts/vc_audit.py` · 직렬 3.15/3.12 `vc-verify-all` · 6파일/7필드 · 4아카이브 드라이런 · 이중 감사) | `PASS / FAIL / PENDING` | 테스트 수 · 패리티 · 감사 결과 |
| **2단계** | `main` 푸시 & 원격 Ubuntu Linux CI (`VeriCrate CI` + 해당 시 `Tier 2 Showcase`) | `PASS / FAIL / PENDING` | 커밋 SHA · Actions 잡 결과 |
| **3단계** | `vX.Y.Z` 태그 푸시 & `VeriCrate Release` (`build-and-release` · GitHub Release) | `PASS / FAIL / PENDING / BLOCKED` | 태그 · Release URL · 4아카이브+SHA256SUMS |
| **4단계** | 패키지 레지스트리 배포 (**PyPI** `vericrate` + **npm** `vericrate`, `@vericrate/mcp`) | `LIVE / SKIPPED / FAIL / PENDING` | PyPI/npm 실조회 버전 (OIDC/토큰 모드) |
| **5단계** | **Official MCP Registry** (`io.github.kpcpark/vericrate`) | `LIVE / SKIPPED / FAIL / PENDING` | MCP Registry 실조회 버전 |
| **6단계** | 웹·게이트 듀얼 도메인 동기화 (`vericrate.dev` + `vericrate.pages.dev` 비-301 HTTP 200 · 공개 부분집합 패리티 · `og-card.png` · `gate.vericrate.dev/health`) | `LIVE / FAIL / PENDING` | 실조회 `engine_version` · 비-301 · 부분집합 패리티 · `og-card.png` 해상도 · Gate 헬스 |
| **7단계** | 라이브 스모크 (`uvx` · `npx.cmd` · `@vericrate/mcp`) & `ROADMAP.md` 마감 + `--check-registry-candidates` | `PASS / FAIL / PENDING` | 클린 `%TEMP%` 실측 결과 · `ROADMAP.md` 마감 · 후보 탐지 결과 · E2E 결론 |

   - **Fail-Closed 6단계 게이트:** 5단계가 완료되어도 **6단계가 `PENDING`이면 절대 E2E 완료로 닫지 않는다.** 채팅 응답 시점에 형제 워크스페이스 폴더를 읽기 전용으로 확인해 `[다음 단계 안내]`(`Part 1`)에 호스팅 저장소 폴더명과 6단계 시작 프롬프트를 출력하고, §2 규칙에 따라 7단계(라이브 스모크·`ROADMAP.md` 마감)를 독립 **`#### [후속 파트 안내: Part 2 / 2]`** 블록(추가 파트가 있으면 `Part k / N`)으로 처음부터 함께 출력한다.
