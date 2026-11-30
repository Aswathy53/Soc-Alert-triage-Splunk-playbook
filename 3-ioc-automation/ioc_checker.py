import os
import requests

# Extracted IoCs from Case 01 (Phishing) and Case 02 (RDP Brute-Force)
IOC_LIST = [
    {"indicator": "198.51.100.42", "type": "ip", "case": "INC-2026-001 (Phishing Sender IP)"},
    {"indicator": "accounts-verify-example.org", "type": "domain", "case": "INC-2026-001 (Phishing Domain)"},
    {"indicator": "185.220.101.44", "type": "ip", "case": "INC-2026-002 (RDP Brute-Force IP)"},
]

VT_API_KEY = os.getenv("VT_API_KEY", "")


def check_virustotal(indicator: str, ioc_type: str) -> dict:
    """Queries VirusTotal v3 API for IP or domain reputation with error handling."""
    if not VT_API_KEY:
        simulated = {
            "198.51.100.42": {"malicious": 6, "suspicious": 2, "detail": "Country: NL"},
            "accounts-verify-example.org": {"malicious": 9, "suspicious": 1, "detail": "Category: Phishing"},
            "185.220.101.44": {"malicious": 14, "suspicious": 3, "detail": "Country: DE"},
        }
        return simulated.get(indicator, {"malicious": 0, "suspicious": 0, "detail": "No record"})

    endpoint = "ip_addresses" if ioc_type == "ip" else "domains"
    url = f"https://www.virustotal.com/api/v3/{endpoint}/{indicator}"
    headers = {"x-apikey": VT_API_KEY}

    try:
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        detail = f"Country: {attributes.get('country', 'N/A')}" if ioc_type == "ip" else "Domain Lookup"
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "detail": detail,
        }
    except requests.exceptions.Timeout:
        return {"malicious": -1, "suspicious": 0, "detail": "Error: Request timed out"}
    except requests.exceptions.HTTPError as err:
        return {"malicious": -1, "suspicious": 0, "detail": f"HTTP Error: {err.response.status_code}"}
    except requests.exceptions.RequestException as err:
        return {"malicious": -1, "suspicious": 0, "detail": f"Network Error: {err}"}


def main():
    print("=== SOC L1 IoC Threat Intelligence Enrichment ===\n")
    for item in IOC_LIST:
        result = check_virustotal(item["indicator"], item["type"])
        if result["malicious"] == -1:
            verdict = "LOOKUP FAILED - MANUAL CHECK"
        elif result["malicious"] >= 3:
            verdict = "MALICIOUS - BLOCK"
        else:
            verdict = "CLEAN / MONITOR"

        print(f"Case      : {item['case']}")
        print(f"Indicator : {item['indicator']} ({item['type'].upper()})")
        print(f"Info      : {result['detail']}")
        print(f"Detections: {result['malicious']} Malicious / {result['suspicious']} Suspicious")
        print(f"Action    : {verdict}\n" + "-" * 52)


if __name__ == "__main__":
    main()
