---
channel: github_issue
subject: Re: Reproducibility logs and dependency pin for PR #142
allow_live_meeting: false
question_ids: [Q1, Q2]
allowed_emails: []
---

Thank you for reviewing PR #142. Here are written answers to both questions with pinned evidence:

- **Q1 (Toolchain & DOI Pin):** The build is pinned to `leanprover/lean4:v4.36.0` in `lean-toolchain` and archived at https://doi.org/10.5281/zenodo.12345678. Source changes are visible at https://github.com/example/spec-repo.
- **Q2 (Sanitized Diagnostic Output):** In CI run `#408`, we scrubbed the header to `Authorization: [REDACTED]` and replaced all workstation paths with the repo-relative path `configs/ci-runner.json`. Automated notifications are routed through `ci-bot@users.noreply.github.com`.

As an independent contributor, I will keep all follow-up notes documented asynchronously in this GitHub issue thread. Please comment here if you need additional test vectors.
