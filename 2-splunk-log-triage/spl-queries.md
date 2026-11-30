# Splunk SPL Investigation Queries — Case 02

## 1. Detect Brute-Force Login Spikes (EventCode 4625)
```spl
index=main EventCode=4625 | stats count by src_ip, Account_Name, Logon_Type | where count > 5
