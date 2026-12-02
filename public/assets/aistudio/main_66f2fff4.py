import os
import re
import json
import ipaddress
import requests
from datetime import datetime, timezone
from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
VT_BASE_URL = "https://www.virustotal.com/api/v3"
REPORT_DIR = "reports"
os.makedirs(REPORT_DIR, exist_ok=True)


def validate_ioc(ioc):
    ioc = str(ioc).strip()
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"[a-fA-F0-9]{32}", ioc):
        return "md5"
    if re.fullmatch(r"[a-fA-F0-9]{40}", ioc):
        return "sha1"
    if re.fullmatch(r"[a-fA-F0-9]{64}", ioc):
        return "sha256"
    domain_pattern = (
        r"^(?=.{1,253}$)(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )
    if re.fullmatch(domain_pattern, ioc):
        return "domain"
    return None


def check_virustotal(ioc, ioc_type):
    if not VT_API_KEY:
        return {"error": "VirusTotal API key missing"}
    endpoint_map = {
        "ip": f"{VT_BASE_URL}/ip_addresses/{ioc}",
        "domain": f"{VT_BASE_URL}/domains/{ioc}",
        "md5": f"{VT_BASE_URL}/files/{ioc}",
        "sha1": f"{VT_BASE_URL}/files/{ioc}",
        "sha256": f"{VT_BASE_URL}/files/{ioc}",
    }
    endpoint = endpoint_map.get(ioc_type)
    if not endpoint:
        return {"error": "Unsupported IOC type"}
    try:
        response = requests.get(endpoint, headers={"x-apikey": VT_API_KEY}, timeout=30)
        if response.status_code == 404:
            return {"error": "IOC not found in VirusTotal"}
        if response.status_code == 429:
            return {"error": "VirusTotal rate limit reached. Wait before retrying."}
        response.raise_for_status()
        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        total = sum(stats.values())
        malicious = stats.get("malicious", 0)
        country = attributes.get("country", "Unknown")
        # VirusTotal provides ISO country codes (for example, US).
        # Continent is read from VT when available; otherwise infer the
        # standard continent code from the country code.
        continent = attributes.get("continent")
        continent_by_country = {
            "US": "NA", "CA": "NA", "MX": "NA",
            "GB": "EU", "DE": "EU", "FR": "EU", "IT": "EU", "ES": "EU",
            "IN": "AS", "CN": "AS", "JP": "AS", "SG": "AS", "KR": "AS",
            "AU": "OC", "NZ": "OC",
            "BR": "SA", "AR": "SA", "CL": "SA",
            "ZA": "AF", "NG": "AF", "EG": "AF",
        }
        if not continent:
            continent = continent_by_country.get(str(country).upper(), "Unknown")
        as_label = attributes.get("as_owner", "Unknown")
        return {
            "malicious": malicious,
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attributes.get("reputation", 0),
            "country": country,
            "continent": continent,
            "as_owner": as_label,
            "autonomous_system_label": as_label,
            "total_scans": total,
            "vt_malicious_percent": (malicious / total * 100) if total else None,
        }
    except requests.exceptions.RequestException as exc:
        return {"error": str(exc)}
    except (ValueError, TypeError):
        return {"error": "Could not parse VirusTotal response"}


def calculate_risk(vt_data):
    """VirusTotal-only score: malicious detections / total engines * 100."""
    malicious = vt_data.get("malicious", 0)
    total = vt_data.get("total_scans", 0)
    percent = vt_data.get("vt_malicious_percent")
    if percent is None and total:
        percent = malicious / total * 100
    if not isinstance(percent, (int, float)):
        score, risk = None, "UNKNOWN"
    else:
        score = max(0.0, min(100.0, float(percent)))
        if score < 20:
            risk = "LOW"
        elif score < 40:
            risk = "MEDIUM"
        elif score < 70:
            risk = "HIGH"
        else:
            risk = "CRITICAL"
    return {
        "risk_score": round(score, 2) if score is not None else None,
        "risk_level": risk,
        "vt_malicious_percent": round(percent, 2) if percent is not None else None,
        "formula": "VirusTotal malicious detections / total engines × 100",
    }


def investigate_ioc(ioc):
    ioc = str(ioc).strip()
    ioc_type = validate_ioc(ioc)
    if not ioc_type:
        return {"ioc": ioc, "ioc_type": None, "error": "Invalid IOC format"}
    vt = check_virustotal(ioc, ioc_type)
    risk = calculate_risk(vt)
    return {"ioc": ioc, "ioc_type": ioc_type, "virustotal": vt, "risk_assessment": risk}


def generate_report(ioc, ioc_type, vt, risk):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    safe_ioc = re.sub(r"[^a-zA-Z0-9_.-]", "_", ioc)[:70]
    stem = f"IOC_Report_{safe_ioc}_{timestamp}"
    report = {
        "investigation_time_utc": datetime.now(timezone.utc).isoformat(),
        "ioc": ioc, "ioc_type": ioc_type,
        "virustotal": vt, "risk_assessment": risk
    }
    json_path = os.path.join(REPORT_DIR, stem + ".json")
    txt_path = os.path.join(REPORT_DIR, stem + ".txt")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4)
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("IOC INVESTIGATION REPORT\n" + "=" * 45 + "\n")
        f.write(f"IOC: {ioc}\nType: {ioc_type}\nTime (UTC): {report['investigation_time_utc']}\n\n")
        f.write("VIRUSTOTAL\n" + "-" * 25 + "\n")
        for key in ("malicious", "suspicious", "harmless", "undetected", "total_scans", "vt_malicious_percent", "reputation", "country", "as_owner"):
            f.write(f"{key.replace('_',' ').title()}: {vt.get(key, 'N/A')}\n")
        f.write("\nRISK ASSESSMENT\n" + "-" * 25 + "\n")
        f.write(f"Score: {risk.get('risk_score', 'N/A')}/100\nLevel: {risk.get('risk_level')}\n")
        f.write(f"Formula: {risk.get('formula')}\n\nDisclaimer: Automated assessment; verify with analyst judgement.\n")
    return json_path, txt_path


def main():
    print("VirusTotal IOC Investigation Tool")
    ioc = input("Enter IP, domain, or file hash: ").strip()
    result = investigate_ioc(ioc)
    if result.get("error"):
        print(result["error"])
        return
    print(json.dumps(result, indent=2))
    paths = generate_report(ioc, result["ioc_type"], result["virustotal"], result["risk_assessment"])
    print("Reports:", *paths, sep="\\n")


if __name__ == "__main__":
    main()
