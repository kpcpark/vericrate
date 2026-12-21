# Compliance Change Diff Review: Privileged Access & Logging SOP

- **Baseline Version:** 2.0
- **Target Version:** 2.1
- **Effective Date:** 2027-05-01

## Changes

### CHG-1: Section 4.1 — FIDO2 MFA Enforcement
- **Change ID:** CHG-1
- **Clause ID:** Section 4.1
- **Change Type:** modified
- **Impact:** strictened
- **Before:** Privileged administrators shall authenticate using TOTP or SMS multi-factor authentication.
- **After:** Privileged administrators shall authenticate using phishing-resistant FIDO2 hardware security keys.
- **Affected Controls:** IAM-04, SOC2-CC6.1
- **Owner:** Security Lead
- **Due Date:** 2027-04-15
- **Sign-off:** Security Lead (approved)
- **Evidence Ref:** CAB-2027-108

### CHG-2: Section 6.3 — Immutable Audit Log Hashing
- **Change ID:** CHG-2
- **Clause ID:** Section 6.3
- **Change Type:** added
- **Impact:** new_obligation
- **Before:** (none)
- **After:** Production access logs shall emit daily SHA-256 digest checkpoints to write-once archival storage.
- **Affected Controls:** LOG-07, ISO27001-A.8.15
- **Owner:** Platform Engineering Lead
- **Due Date:** 2027-04-25
- **Sign-off:** Platform Engineering Lead (approved)
- **Evidence Ref:** https://example.org/audits/cab-2027-109

### CHG-3: Section 9.2 — Legacy Fax Intake Removal
- **Change ID:** CHG-3
- **Clause ID:** Section 9.2
- **Change Type:** removed
- **Impact:** relaxed
- **Before:** Emergency access requests may be submitted via dedicated compliance fax line.
- **After:** (none)
- **Affected Controls:** IAM-11
- **Owner:** Compliance Manager
- **Due Date:** N/A
- **Sign-off:** Compliance Manager (approved)

## Sign-off Matrix

| Role | Status | Evidence Ref |
| --- | --- | --- |
| Security Lead | approved | CAB-2027-108 |
| Platform Engineering Lead | approved | CAB-2027-109 |
| Compliance Manager | required | CAB-2027-110 |
