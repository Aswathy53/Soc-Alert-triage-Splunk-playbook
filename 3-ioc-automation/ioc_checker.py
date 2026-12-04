import os
import requests

# Read API key from environment variable so secrets are never hardcoded on GitHub
API_KEY = os.getenv("VT_API_KEY", "YOUR_VIRUSTOTAL_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"

def check_ip(ip_address):
    url = f"{BASE_URL}/ip_addresses/{ip_address}"
    headers = {"x-apikey": API_KEY}
    response = requests.get(url, headers=headers, timeout=10)
    if response.status_code == 200:
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        verdict = "MALICIOUS" if malicious > 0 else "CLEAN"
        print(f"[IP]   {ip_address:<18} -> Verdict: {verdict:<9} (Malicious: {malicious}, Suspicious: {suspicious}, Harmless: {harmless})")
    else:
        print(f"[IP]   {ip_address:<18} -> Error {response.status_code}: {response.text[:60]}")

def check_hash(file_hash):
    url = f"{BASE_URL}/files/{file_hash}"
    headers = {"x-apikey": API_KEY}
    response = requests.get(url, headers=headers, timeout=10)
    if response.status_code == 200:
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        verdict = "MALICIOUS" if malicious > 0 else "CLEAN"
        print(f"[HASH] {file_hash[:16]}... -> Verdict: {verdict:<9} (Malicious: {malicious}, Suspicious: {suspicious}, Harmless: {harmless})")
    else:
        print(f"[HASH] {file_hash[:16]}... -> Error {response.status_code}: {response.text[:60]}")

if __name__ == "__main__":
    print("=== SOC L1 IOC Reputation Checker (VirusTotal v3) ===\n")
    # Sample IOCs: 1.1.1.1 & 8.8.8.8 (Benign DNS) + EICAR standard test file SHA-256 hash
    sample_ips = ["1.1.1.1", "8.8.8.8"]
    eicar_sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

    for ip in sample_ips:
        check_ip(ip)
    check_hash(eicar_sha256)