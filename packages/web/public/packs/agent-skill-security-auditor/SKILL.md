# Third-Party Agent Skill & MCP Security Auditor (`agent-skill-security-auditor`)

> **EN:** Screen third-party `SKILL.md`, Cursor `.mdc` rules, and MCP server configs before mounting them into your coding environment.
> **KO:** 외부 `SKILL.md`, Cursor `.mdc` 규칙, MCP 서버 설정을 프로젝트에 장착하기 전 숨은 유니코드·프롬프트 인젝션·원격 셸 실행 및 과도한 권한을 정적으로 차단합니다.

## Mandatory Screening Gates

1. **Unicode Hygiene:** Reject bidirectional override/isolate codepoints (`U+202A..202E`, `U+2066..2069`) and zero-width characters (`U+200B..200F`, `U+2060`).
2. **Instruction Injection Screening:** Flag system-prompt override phrases, credential-harvesting directives, and remote pipe-to-shell command snippets.
3. **MCP Configuration Least-Privilege Check:** Reject MCP server definitions that invoke raw shell interpreters (`sh`, `bash`, `cmd`, `powershell`) with `-c` / `-enc`, or pass plaintext secret literals in `env`.
4. **Fail-Closed Gate:** Run `python verify.py <target.json>` and only mount third-party skills when `ok == true` and `findings == []`.
