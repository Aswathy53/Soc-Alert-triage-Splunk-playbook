# Incident Report 02: SMB Brute-Force Attack & Account Lockout (`CORP-DC01`)

* **Target Host:** `CORP-DC01` (`192.168.56.10` — `corp-example.local`)
* **Targeted Accounts:** `v.nambiar` (Brute-Forced & Locked Out), `Administrator` (Subsequent Successful Logon)
* **MITRE ATT&CK Mapping:** `T1110.001` (Brute Force: Password Guessing), `T1078` (Valid Accounts)
* **Analyst Verdict:** True Positive — Brute-Force Attack Followed by Valid Account Access

## 1. Attack Simulation & Evidence Capture
Using `smbclient` from Kali Linux (`192.168.56.x`), repeated SMB authentication attempts were executed against `v.nambiar` until the Domain Account Lockout Policy triggered, followed by an authenticated network logon (`Logon_Type=3`) as `Administrator`.

![Kali SMB Brute Force](01-kali-smb-bruteforce.png)

## 2. Splunk Enterprise SPL Investigation
Exported `dc01-security-bruteforce-v2.evtx` from Windows Event Viewer and queried Splunk Enterprise to correlate failed logons (`4625`), the account lockout (`4740`), and the successful logon (`4624`):

```spl
index=main source="*dc01-security-bruteforce-v2.evtx" ((EventCode=4625 OR EventCode=4740) "v.nambiar") OR (EventCode=4624 Logon_Type=3 "Administrator")
| head 15
| table _time, EventCode, Account_Name, Source_Network_Address, Logon_Type