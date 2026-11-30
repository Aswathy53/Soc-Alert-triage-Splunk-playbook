# L1 Incident Triage Report — Case 01: Invoice Credential Harvesting

## 1. Alert Overview
* **Incident ID:** INC-2026-001
* **Category:** Phishing / Credential Harvesting
* **Severity:** High
* **Verdict:** True Positive
* **MITRE ATT&CK:** T1566.002 (Phishing: Spearphishing Link)

## 2. Email Header & Authentication Analysis
| Field | Observed Value | Finding / Red Flag |
| :--- | :--- | :--- |
| **From** | `"Corporate Finance Portal" <billing@corp-example.com>` | Spoofed internal display name & domain |
| **Return-Path** | `billing-alert@accounts-verify-example.org` | Mismatched external lookalike domain |
| **Reply-To** | `urgent-payments@accounts-verify-example.org` | Replies routed to external attacker domain |
| **Originating IP** | `198.51.100.42` | Unauthorized external mail server |
| **SPF / DKIM / DMARC** | `spf=fail` \| `dkim=none` \| `dmarc=fail (p=REJECT)` | Failed all sender authentication checks |

## 3. Payload & URL Analysis
* **Defanged URL:** `hxxps://login-portal[.]accounts-verify-example[.]org/auth?user=ZmluYW5jZS50ZWFtQGNvcnAtZXhhbXBsZS5jb20=`
* **Base64 Parameter Decode:** `finance.team@corp-example.com`
* **Assessment:** The link directs the victim to a lookalike authentication portal and pre-fills the target's email address via the `user` query parameter to increase credential harvesting success.

## 4. Extracted Indicators of Compromise (IoCs)
* **Sender IP:** `198.51.100.42`
* **Malicious Domain:** `accounts-verify-example.org`
* **Malicious Subdomain:** `login-portal.accounts-verify-example.org`

## 5. Containment & Remediation Actions
1. **Email Gateway:** Block sender domain `accounts-verify-example.org` and purge matching emails from all user mailboxes.
2. **Perimeter / Firewall / Proxy:** Block outbound HTTP/HTTPS traffic to `login-portal.accounts-verify-example.org` and `198.51.100.42`.
3. **Endpoint & Identity:** Check proxy logs to confirm whether `finance.team@corp-example.com` clicked the link; if clicked, force a password reset and revoke active M365 sessions.
