# SOC Alert Triage & Splunk Incident Response Playbook

A practical, beginner-friendly Level 1 (L1) Security Operations Center (SOC) portfolio demonstrating end-to-end alert triage, email header forensics, Splunk Enterprise SIEM log analysis, and Python-based Indicator of Compromise (IOC) enrichment.

## Repository Structure

| Module | Focus Area | Tools & Techniques |
| :--- | :--- | :--- |
| **`1-phishing-triage/`** | Phishing Email Header & Payload Analysis | Email Header Forensics (`SPF`, `DKIM`, `DMARC`, `Return-Path`), CyberChef (`From Base64`, `Defang URL`) |
| **`2-splunk-log-triage/`** | SMB Brute-Force & Lockout SIEM Investigation | Kali Linux (`smbclient`), Windows Server 2022 (`CORP-DC01`), Splunk Enterprise (SPL), MITRE ATT&CK (`T1110`, `T1078`) |
| **`3-ioc-automation/`** | Automated Threat Intel IOC Enrichment | Python (`requests`), VirusTotal v3 REST API (IP & SHA-256 Hash Reputation) |

---

## Key Triage Workflows Covered

1. **Phishing Alert Triage (`1-phishing-triage`)**
   * Audited raw `.eml` headers to detect domain spoofing (`Return-Path` mismatch and `DMARC=fail`).
   * Extracted and decoded an obfuscated Base64 payload URL safely in CyberChef without triggering active network connections.
   * Documented containment and remediation steps (sender domain block, mailbox purge, password reset).

2. **Brute-Force & Account Lockout Investigation in Splunk (`2-splunk-log-triage`)**
   * Simulated an SMB credential brute-force attack from Kali Linux against `CORP-DC01` (`192.168.56.10`) targeting Active Directory user `v.nambiar`, followed by a successful network logon (`Administrator`).
   * Ingested Windows Security `.evtx` logs into Splunk Enterprise and correlated **Event ID `4625`** (Failed Logon), **Event ID `4740`** (Account Lockout), and **Event ID `4624`** (Successful Logon).

3. **Automated IOC Enrichment (`3-ioc-automation`)**
   * Built `ioc_checker.py` using Python and the VirusTotal v3 API to automate IP address and file SHA-256 reputation lookups, reducing manual L1 alert triage time.