# Compliance Change Diff Review: Draft API Governance SOP

- **Baseline Version:** 1.0
- **Target Version:** 1.1

## Changes

### CHG-1: Section 4.1 — Breaking Auth Header Change
- **Change ID:** CHG-1
- **Clause ID:** Section 4.1
- **Change Type:** modified
- **Impact:** breaking
- **Before:** Clients may pass API tokens in query strings for internal health checks.
- **After:** Query-string API tokens are prohibited; clients shall use Authorization Bearer headers only.
- **Affected Controls:** API-02
- **Owner:** Security Lead
- **Due Date:** 2027-06-01

### CHG-2: Section 5.4 — Missing Due Date and Pending Sign-off
- **Change ID:** CHG-2
- **Clause ID:** Section 5.4
- **Change Type:** added
- **Impact:** strictened
- **Before:** (none)
- **After:** All webhook secrets shall rotate every 60 days.
- **Affected Controls:** API-09
- **Owner:** Security Lead
- **Due Date:** TBD
- **Sign-off:** pending

### CHG-3: Section 4.1 — Duplicate Clause and No-Op Diff
- **Change ID:** CHG-3
- **Clause ID:** Section 4.1
- **Change Type:** modified
- **Impact:** neutral
- **Before:** Rate limits apply per tenant.
- **After:** Rate limits   apply per tenant.
- **Affected Controls:** API-05

## Sign-off Matrix

| Role | Status |
| --- | --- |
| Security Lead | approved |
