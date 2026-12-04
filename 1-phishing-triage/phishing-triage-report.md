# Incident Report 01: Suspected Credential Harvesting Phishing Email

* **Alert Severity:** High
* **MITRE ATT&CK Mapping:** `T1566.002` (Phishing: Spearphishing Link)
* **Analyst Verdict:** True Positive — Malicious Phishing Attempt

## 1. Email Header Analysis
* **Authentication Checks:** `SPF=softfail`, `DKIM=none`, `DMARC=fail`
* **Sender Mismatch:** The visible `From` header impersonated internal IT/Microsoft support, while the actual `Return-Path` and originating `Received` relay pointed to an unauthorized external mail server.

## 2. Payload Decoding (CyberChef)
* Extracted the encoded parameter from the embedded HTML hyperlink.
* Decoded using CyberChef's **From Base64** and **Defang URL** recipes to safely reveal the underlying credential-harvesting URL (`hxxp://...`) without initiating outbound traffic.

![CyberChef Base64 Decoding](01-cyberchef-base64-decode.png)

## 3. L1 Containment & Remediation Actions
1. Blocked the sender address, `Return-Path` domain, and decoded phishing URL on the email gateway and web proxy.
2. Searched mail logs for other recipients who received the same message and purged matching emails.
3. Verified proxy logs for any internal clicks and enforced password resets + MFA session revocation for affected accounts.