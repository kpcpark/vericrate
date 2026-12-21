# VeriCrate — Project Constitution & Operating Rules (`AGENTS.md`)

`C:\Users\pc\Downloads\vericrate`의 상시 운영 헌법이다. 본 저장소는 **완전 독립·클린룸 상업/오픈 인프라 프로젝트**이며, 타 로컬 연구·비공개 저장소 및 외부 학술 프로젝트와 물리·코드·브랜딩 면에서 100% 격리한다.

---

## 1. 제품 정체성 & 핵심 아키텍처

- **브랜드:** **VeriCrate** (`vericrate`) — *The verified registry and package manager for formal specifications and audit-ready AI agent packs.*
- **Dual-Wing 단일 코어 구조 (`VerifiedItem` v1, [`schemas/verified-item.schema.json`](schemas/verified-item.schema.json)):**
  - **Wing 1 (`/registry`):** 학술 Lean 4 · 형식 명세 · 라이브 인용 검증 레지스트리(초고속 기계 검증 + GitHub OIDC 서명 + Palomar 호환 사전진단).
  - **Wing 2 (`/library`):** 전문가·기업 실무자 및 AI 에이전트용 **즉시 장착형 검증 AI 매뉴얼·스킬 팩 마켓** — **Track A (Audit-Ready 기업 실무 SOP 50%) + Track B (기술·검증 팩 50%)**, 영어 시드 카탈로그 + 판매자·기여자 언어 자유(표준 BCP-47 다국어 태그 지원).
  - **공통 진입 자석 (3-in-1 60초 무료 사전진단 CLI/Action):** ① Lean/Palomar 사전진단, ② 라이브 인용·스코프 감사기(arXiv/CrossRef/DataCite), ③ `SKILL.md`/AI 팩 보안·스키마 린터.
- **초저비용 스택 (`$0/월` 시작):** Cloudflare Pages + Workers + R2 (Phase 0 정적 사이트·CLI·MCP 우선 → Phase 1 Supabase Auth/DB·비수탁 MoR/웹훅 결제·BYOK/크레딧 패스트트랙 확장).
- **설계 정본:** [`docs/PHASE0_BLUEPRINT.md`](docs/PHASE0_BLUEPRINT.md).

---

## 2. 불변 격리 · 보안 · 신뢰 경계 (Fail-Closed)

1. **100% 클린룸 격리 & 브랜딩 방화벽:**
   - 외부 비공개 로컬 저장소·비공개 도구·내부 연구 워크플로우 용어 및 미공개 원고를 본 저장소에 절대 복사·참조·노출하지 않는다.
   - 공개 페이지·README·프로필에는 사실 기반 개인 약력(*"Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor"*)만 표기하며, 특정 대학·외부 오픈소스 조직·레지스트리와의 공식 제휴나 보증을 암시하지 않는다.
   - 타 플랫폼 비공개 API 크롤링·상표 사칭을 금지하며, 오직 공개 오픈소스(MIT 등) 저장소·Zenodo DOI·제작자 직접 제출물만 적법하게 인덱싱한다.
2. **Tier 0 Safety Gate (모든 `/library` 팩 필수 · Fail-Closed):**
   - 모든 팩 버전은 번들 **SHA-256 콘텐츠 해시로 불변 동결**한다(사후 무검증 교체 금지).
   - 동봉 검증 스크립트에 대해 정적 AST/정규식 스캔으로 `subprocess`, `os.system`, `eval`, `exec`, `.env`/키 파일 읽기, 미선언 외부 네트워크 호출을 차단한다.
   - `SKILL.md`/지시문에서 숨은 유니코드/양방향(bidi) 제어 문자·프롬프트 인젝션/유출 패턴을 정적 스캔한다.
   - 모든 팩은 명시적 `permissions` 매니페스트(`network`, `shell`, `filesystem`, `secrets_access`)를 공개 카드에 표기한다.
3. **Public Spec / Gated Payload 분리:**
   - 문제 정의·방지 실패 유형·권한 카드·검증 영수증·입출력 스키마·설치 명령은 SEO·`/llms.txt`·MCP 검색을 위해 항상 공개한다.
   - 유료 팩(Phase 1+)의 본체 지시문·테스트 벡터·업데이트 피드만 라이선스 토큰으로 보호한다(무료 팩은 100% 원클릭 공개).
4. **Zero Pay-to-Win & 스냅샷 영수증 불변:**
   - 유료 기능(패스트트랙·Creator Pro·마켓 수수료)은 **검증 합격 기준을 절대 완화하지 않으며**, 오직 처리 속도·전환 도구·유통 편의에만 과금한다.
   - 모든 배지·영수증은 `commit_sha` 또는 `bundle_sha256` · `verified_at` · `engine_version`을 명시 고정한다.
5. **시크릿·개인정보 위생:**
   - `.env`·API 키·개인 이메일 커밋 금지. 본 저장소 Git `user.email`은 항상 `362097895+kpcpark@users.noreply.github.com`을 유지한다.

---

## 3. 로컬 실행 환경 & 자동화 원칙

- **OS / 셸:** Windows / Windows PowerShell 5.1(`&&`/`||` 대신 `;` 및 `$LASTEXITCODE` 확인; POSIX 플래그 가정 금지).
- **검증된 로컬 런타임:** `Node v26.13.0`, `uv 0.13.7`, `git 2.56.1` (단일 CPU PC, 16GB RAM, GPU 없음).
- **PowerShell `npm`/`npx` 주의:** 시스템 실행 정책상 `npm.ps1`/`npx.ps1`이 차단되므로 PowerShell에서는 반드시 **`npm.cmd`** 및 **`npx.cmd`**를 호출한다. Python 실행은 **`uv run --no-project python`**(또는 프로젝트 `.venv`)을 사용한다.
- **최소 수동 작업 원칙:** 코드 작성, 스키마 검증, 단위/통합 테스트, 12종 시드 팩 제작·검증, 정적 웹 빌드, 로컬 프리뷰 점검, 배포 설정 작성은 에이전트가 끝까지 자율 수행한다. 사용자 수동 작업은 불가피한 브라우저 로그인·OAuth 연결·외부 리포/도메인 생성·결제/세무 등록 클릭으로만 최소화한다.
- **읽기 전용 우선 원칙:** 사용자가 순수 질문·의견·검토("답변만", "수정 없이")를 요청할 때는 임의로 파일을 수정하지 않는다.
- **100% 비동기 외부 소통 & 한국어 응답:** 외부 문서·이슈·사이트 어디에도 미승인 실시간 통화/미팅 제안을 넣지 않으며, 사용자 대상 모든 보고·진행 요약·안내는 **한국어**로 작성한다.
