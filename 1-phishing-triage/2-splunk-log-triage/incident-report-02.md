**`incident-report-02.md`:**
```markdown
# L1 Incident Triage Report — Case 02: RDP Brute-Force & Account Compromise

## 1. Alert Overview
* **Incident ID:** INC-2026-002
* **Category:** Brute-Force / Unauthorized Access
* **Severity:** Critical
* **Verdict:** True Positive (Confirmed Compromise)
* **MITRE ATT&CK:** T1110.001 (Brute Force: Password Guessing)

## 2. Investigation Findings
* **Target Host:** `DC01.corp-example.local`
* **Compromised Account:** `admin_backup`
* **Attacker IP:** `185.220.101.44`
* **Logon Type:** `10` (RemoteInteractive / RDP)
* **Timeline:** Between `08:14:01` and `08:14:15`, `185.220.101.44` generated 8 rapid failed logons (`EventCode=4625`) against `admin_backup`, followed by a successful authentication (`EventCode=4624`) at `08:14:18`.

## 3. Containment & Remediation Actions
1. **Immediate Identity Containment:** Disable the `admin_backup` Active Directory account immediately and terminate all active RDP sessions on `DC01.corp-example.local`.
2. **Perimeter Blocking:** Block external IP `185.220.101.44` at the perimeter firewall and restrict external RDP (TCP 3389) behind VPN + MFA.
3. **Escalation & Forensics:** Escalate to L2 Incident Response to audit actions performed by `admin_backup` after `08:14:18` (check for new accounts `4720` or privilege changes `4728`).
