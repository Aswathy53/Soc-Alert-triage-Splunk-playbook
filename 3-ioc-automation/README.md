# Automated Threat Intelligence IOC Checker (`ioc_checker.py`)

A lightweight Python script built for L1 SOC alert enrichment using the **VirusTotal v3 REST API** to check IP address and file SHA-256 reputation verdicts.

## Usage

```bash
pip install requests
set VT_API_KEY=your_virustotal_api_key_here
python ioc_checker.py