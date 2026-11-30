# SOC Alert Triage, Splunk Log Analysis & Threat Intel Playbook

A practical **L1 Security Operations Center (SOC)** portfolio project demonstrating end-to-end alert triage across email phishing investigations, Splunk Enterprise SIEM authentication log analysis, Python IoC enrichment, and MITRE ATT&CK incident reporting.

## Executive Case Summary

| Case ID | Alert Source | Severity | MITRE ATT&CK | Key Evidence | False-Positive Assessment | Recommended Action |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **INC-2026-001** | Email Gateway Phishing Alert | High | `T1566.002` (Spearphishing Link) | `spf=fail`, `dmarc=fail`, lookalike domain `accounts-verify-example.org`, Base64 target email in URL | **Ruled Out:** External unauthenticated domain spoofing internal Finance display name with credential-harvesting URI | Block sender domain/IP, purge inbox, reset user session if clicked |
| **INC-2026-002** | Splunk SIEM (`EventCode=4625`/`4624`) | Critical | `T1110.001` (Password Guessing) | 8 failed RDP logons (`Logon_Type=10`) in 14s from `185.220.101.44` followed by `4624` success on `admin_backup` | **Ruled Out:** External IP outside corporate VPN range; high-velocity bursts followed by immediate logon confirm compromise | Disable `admin_backup`, block `185.220.101.44`, restrict RDP behind VPN/MFA |

## Repository Structure

```text
Soc-Alert-triage-Splunk-playbook/
├── 1-phishing-triage/
│   ├── case-01-invoice-lure.eml       # Sanitized phishing email sample
│   ├── cyberchef-decode.png           # Base64 URL parameter decode proof
│   └── incident-report-01.md          # L1 triage & containment report (T1566.002)
├── 2-splunk-log-triage/
│   ├── windows-auth-logs.csv          # Windows Security event dataset (4625 & 4624)
│   ├── spl-queries.md                 # SPL queries for brute-force & timeline triage
│   ├── splunk-bruteforce-stats.png    # Splunk aggregation output screenshot
│   ├── splunk-compromise-timeline.png # Splunk attack sequence screenshot
│   └── incident-report-02.md          # L1 escalation & remediation report (T1110.001)
└── 3-ioc-automation/
    ├── ioc_checker.py             # Python script for VirusTotal v3 IP & domain enrichment
    └── ioc-output.png             # Terminal execution proof (demo mode)
