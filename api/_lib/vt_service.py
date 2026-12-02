import csv
import io
import ipaddress
import json
import os
import re
import time
from datetime import datetime, timezone
from typing import Any

import requests
from dotenv import load_dotenv
from openpyxl import Workbook, load_workbook

load_dotenv()

VT_BASE_URL = "https://www.virustotal.com/api/v3"
KNOWN_IP_HEADERS = {"ip", "ip address", "ip_address", "ioc", "address", "indicator"}
MAX_BULK_IPS = 500

CYBERINT_SUMMARY_NOTE = (
    "CYBERINT display rule based on official VirusTotal engine counts — "
    "not an official VirusTotal aggregate verdict."
)

# Standard ISO 3166-1 alpha-2 country -> continent code mapping
CONTINENT_BY_COUNTRY = {
    # North America
    "US": "NA", "CA": "NA", "MX": "NA", "GT": "NA", "BZ": "NA", "HN": "NA",
    "SV": "NA", "NI": "NA", "CR": "NA", "PA": "NA", "CU": "NA", "JM": "NA",
    "HT": "NA", "DO": "NA", "BS": "NA", "BB": "NA", "TT": "NA", "PR": "NA",
    "GL": "NA", "BM": "NA", "KY": "NA", "VG": "NA", "VI": "NA", "AW": "NA",
    "CW": "NA", "SX": "NA", "TC": "NA", "AG": "NA", "DM": "NA", "GD": "NA",
    "KN": "NA", "LC": "NA", "VC": "NA",
    # South America
    "BR": "SA", "AR": "SA", "CL": "SA", "CO": "SA", "PE": "SA", "VE": "SA",
    "EC": "SA", "BO": "SA", "PY": "SA", "UY": "SA", "GY": "SA", "SR": "SA",
    "GF": "SA", "FK": "SA",
    # Europe
    "GB": "EU", "DE": "EU", "FR": "EU", "IT": "EU", "ES": "EU", "PT": "EU",
    "NL": "EU", "BE": "EU", "LU": "EU", "CH": "EU", "AT": "EU", "IE": "EU",
    "DK": "EU", "NO": "EU", "SE": "EU", "FI": "EU", "IS": "EU", "PL": "EU",
    "CZ": "EU", "SK": "EU", "HU": "EU", "RO": "EU", "BG": "EU", "GR": "EU",
    "HR": "EU", "SI": "EU", "RS": "EU", "BA": "EU", "ME": "EU", "MK": "EU",
    "AL": "EU", "EE": "EU", "LV": "EU", "LT": "EU", "UA": "EU", "BY": "EU",
    "MD": "EU", "RU": "EU", "MT": "EU", "CY": "EU", "MC": "EU", "LI": "EU",
    "AD": "EU", "SM": "EU", "VA": "EU", "GI": "EU", "FO": "EU", "AX": "EU",
    # Asia
    "IN": "AS", "CN": "AS", "JP": "AS", "SG": "AS", "KR": "AS", "KP": "AS",
    "TW": "AS", "HK": "AS", "MO": "AS", "TH": "AS", "VN": "AS", "MY": "AS",
    "ID": "AS", "PH": "AS", "PK": "AS", "BD": "AS", "LK": "AS", "NP": "AS",
    "MM": "AS", "KH": "AS", "LA": "AS", "MN": "AS", "KZ": "AS", "UZ": "AS",
    "TM": "AS", "KG": "AS", "TJ": "AS", "AF": "AS", "IR": "AS", "IQ": "AS",
    "SA": "AS", "AE": "AS", "QA": "AS", "KW": "AS", "BH": "AS", "OM": "AS",
    "YE": "AS", "JO": "AS", "LB": "AS", "SY": "AS", "IL": "AS", "PS": "AS",
    "TR": "AS", "GE": "AS", "AM": "AS", "AZ": "AS", "BN": "AS", "BT": "AS",
    "MV": "AS", "TL": "AS",
    # Africa
    "ZA": "AF", "NG": "AF", "EG": "AF", "KE": "AF", "MA": "AF", "DZ": "AF",
    "TN": "AF", "LY": "AF", "ET": "AF", "GH": "AF", "TZ": "AF", "UG": "AF",
    "SD": "AF", "SS": "AF", "AO": "AF", "MZ": "AF", "ZM": "AF", "ZW": "AF",
    "BW": "AF", "NA": "AF", "SN": "AF", "CI": "AF", "CM": "AF", "CD": "AF",
    "CG": "AF", "MG": "AF", "MU": "AF", "SC": "AF", "RW": "AF", "ML": "AF",
    "BF": "AF", "NE": "AF", "TD": "AF", "SO": "AF", "DJ": "AF", "ER": "AF",
    "GA": "AF", "GQ": "AF", "GM": "AF", "GN": "AF", "GW": "AF", "LR": "AF",
    "SL": "AF", "TG": "AF", "BJ": "AF", "MR": "AF", "CV": "AF", "LS": "AF",
    "SZ": "AF", "MW": "AF", "BI": "AF", "CF": "AF", "KM": "AF", "ST": "AF",
    "RE": "AF",
    # Oceania
    "AU": "OC", "NZ": "OC", "FJ": "OC", "PG": "OC", "SB": "OC", "VU": "OC",
    "WS": "OC", "TO": "OC", "KI": "OC", "FM": "OC", "MH": "OC", "PW": "OC",
    "NR": "OC", "TV": "OC", "NC": "OC", "PF": "OC", "GU": "OC", "AS": "OC",
    # Antarctica
    "AQ": "AN",
}


def resolve_continent(attributes_or_vt: dict[str, Any]) -> str:
    continent = attributes_or_vt.get("continent")
    if continent and str(continent).strip() not in ("", "None", "Unknown", "N/A"):
        return str(continent).strip()
    country = str(attributes_or_vt.get("country", "")).strip().upper()
    if not country or country in ("UNKNOWN", "N/A", "NONE"):
        return "Unknown"
    return CONTINENT_BY_COUNTRY.get(country, "Unknown")


def get_vt_api_key() -> str | None:
    load_dotenv(override=False)
    key = os.getenv("VT_API_KEY", "").strip()
    return key if key else None


def validate_ip_address(value: str) -> tuple[str | None, str | None]:
    cleaned = str(value).strip()
    if not cleaned:
        return None, None
    try:
        parsed = ipaddress.ip_address(cleaned)
        return str(parsed), f"IPv{parsed.version}"
    except ValueError:
        return None, None


def extract_owner_from_attributes(attributes: dict[str, Any]) -> str:
    as_owner = attributes.get("as_owner")
    if as_owner and str(as_owner).strip():
        return str(as_owner).strip()

    rdap = attributes.get("rdap") or {}
    entities = rdap.get("entities") or []
    for entity in entities:
        vcard = entity.get("vcard_array") or []
        for entry in vcard:
            if isinstance(entry, dict) and entry.get("name") == "fn":
                vals = entry.get("values") or []
                if vals and str(vals[0]).strip():
                    return str(vals[0]).strip()
    return "Unknown"


def format_as_label(attributes: dict[str, Any]) -> str:
    as_owner = str(attributes.get("as_owner") or "").strip()
    asn = attributes.get("asn")
    if asn is not None and as_owner:
        return f"AS{asn} ({as_owner})"
    if as_owner:
        return as_owner
    if asn is not None:
        return f"AS{asn}"
    return "Unknown"


def compute_cyberint_summary(stats: dict[str, Any] | None) -> tuple[str, bool]:
    """
    CYBERINT display rule (not an official VirusTotal aggregate verdict):
    1. MALICIOUS - if malicious > 0
    2. SUSPICIOUS - if suspicious > 0 and malicious == 0
    3. HARMLESS - if harmless > 0 and malicious == 0 and suspicious == 0
    4. UNDETECTED - if engine stats exist with no malicious/suspicious/harmless verdict
    5. UNKNOWN - if last_analysis_stats is missing or unavailable
    """
    if not isinstance(stats, dict) or not stats:
        return "UNKNOWN", False

    numeric_keys = (
        "malicious",
        "suspicious",
        "harmless",
        "undetected",
        "timeout",
        "confirmed-timeout",
        "failure",
        "type-unsupported",
    )
    has_any_known_key = any(k in stats and isinstance(stats.get(k), (int, float)) for k in numeric_keys)
    total = sum(int(v) for v in stats.values() if isinstance(v, (int, float)))
    if not has_any_known_key or total <= 0:
        return "UNKNOWN", False

    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)

    if malicious > 0:
        return "MALICIOUS", True
    if suspicious > 0:
        return "SUSPICIOUS", True
    if harmless > 0:
        return "HARMLESS", True
    return "UNDETECTED", True


def build_virustotal_result(
    ip_str: str,
    ip_version: str,
    attributes: dict[str, Any],
) -> dict[str, Any]:
    stats = attributes.get("last_analysis_stats")
    summary, analysis_available = compute_cyberint_summary(stats)

    if not analysis_available or not isinstance(stats, dict):
        return {
            "error": "VirusTotal analysis data is unavailable for this IP address.",
            "error_code": "MISSING_ANALYSIS_DATA",
            "analysis_available": False,
            "cyberint_summary": "UNKNOWN",
            "cyberint_summary_note": CYBERINT_SUMMARY_NOTE,
            "ip": ip_str,
            "ip_version": ip_version,
            "country": attributes.get("country") or "Unknown",
            "continent": resolve_continent(attributes),
            "as_label": format_as_label(attributes),
            "network": attributes.get("network") or "Unknown",
            "owner": extract_owner_from_attributes(attributes),
        }

    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    timeout_count = int(stats.get("timeout", 0) or 0)
    confirmed_timeout = int(stats.get("confirmed-timeout", 0) or 0)
    failure = int(stats.get("failure", 0) or 0)
    type_unsupported = int(stats.get("type-unsupported", 0) or 0)

    total_scans = sum(int(v) for v in stats.values() if isinstance(v, (int, float)))
    detection_percent = round((malicious / total_scans) * 100.0, 2) if total_scans > 0 else 0.0
    detection_ratio = f"{malicious}/{total_scans} ({detection_percent:.2f}%)" if total_scans > 0 else "0/0 (0.00%)"

    votes = attributes.get("total_votes") or {}
    harmless_votes = int(votes.get("harmless", 0) or 0)
    malicious_votes = int(votes.get("malicious", 0) or 0)

    country = attributes.get("country") or "Unknown"
    continent = resolve_continent(attributes)
    as_label = format_as_label(attributes)
    network = attributes.get("network") or "Unknown"
    owner = extract_owner_from_attributes(attributes)
    reputation = attributes.get("reputation")
    community_reputation = int(reputation) if isinstance(reputation, (int, float)) else 0

    return {
        "analysis_available": True,
        "ip": ip_str,
        "ip_version": ip_version,
        "country": country,
        "continent": continent,
        "as_label": as_label,
        "as_owner": attributes.get("as_owner") or "Unknown",
        "asn": attributes.get("asn"),
        "network": network,
        "owner": owner,
        "detection_ratio": detection_ratio,
        "detection_percent": detection_percent,
        "total_scans": total_scans,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "timeout": timeout_count,
        "confirmed_timeout": confirmed_timeout,
        "failure": failure,
        "type_unsupported": type_unsupported,
        "last_analysis_stats": {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "timeout": timeout_count,
            "confirmed-timeout": confirmed_timeout,
            "failure": failure,
            "type-unsupported": type_unsupported,
        },
        "community_reputation": community_reputation,
        "total_harmless_votes": harmless_votes,
        "total_malicious_votes": malicious_votes,
        "cyberint_summary": summary,
        "cyberint_summary_note": CYBERINT_SUMMARY_NOTE,
    }


def check_virustotal_ip(ip_str: str, ip_version: str) -> dict[str, Any]:
    api_key = get_vt_api_key()
    if not api_key:
        return {
            "error": "VirusTotal API key is missing. Configure VT_API_KEY in environment variables.",
            "error_code": "MISSING_API_KEY",
            "http_status": 500,
        }

    endpoint = f"{VT_BASE_URL}/ip_addresses/{ip_str}"
    max_attempts = 2
    last_error: dict[str, Any] | None = None

    for attempt in range(max_attempts):
        try:
            response = requests.get(endpoint, headers={"x-apikey": api_key}, timeout=20)
            if response.status_code == 401:
                return {
                    "error": "Unauthorized (HTTP 401): Invalid VirusTotal API key. Verify VT_API_KEY.",
                    "error_code": "UNAUTHORIZED",
                    "http_status": 401,
                }
            if response.status_code == 403:
                return {
                    "error": "Forbidden (HTTP 403): VirusTotal API key lacks permission for this endpoint.",
                    "error_code": "FORBIDDEN",
                    "http_status": 403,
                }
            if response.status_code == 404:
                return {
                    "error": f"IP address {ip_str} was not found in VirusTotal (HTTP 404).",
                    "error_code": "NOT_FOUND",
                    "http_status": 404,
                }
            if response.status_code == 429:
                retry_after = response.headers.get("Retry-After")
                return {
                    "error": "VirusTotal API rate limit reached (HTTP 429). Wait before retrying.",
                    "error_code": "RATE_LIMIT",
                    "rate_limited": True,
                    "retry_after": int(retry_after) if retry_after and retry_after.isdigit() else 15,
                    "http_status": 429,
                }
            if response.status_code >= 500:
                last_error = {
                    "error": f"VirusTotal server returned HTTP {response.status_code}.",
                    "error_code": "UPSTREAM_ERROR",
                    "transient": True,
                    "http_status": 502,
                }
                if attempt + 1 < max_attempts:
                    time.sleep(0.8)
                    continue
                return last_error

            response.raise_for_status()
            payload = response.json()
            attributes = (payload.get("data") or {}).get("attributes")
            if not isinstance(attributes, dict):
                return {
                    "error": "VirusTotal response is missing IP attributes.",
                    "error_code": "MISSING_ANALYSIS_DATA",
                    "http_status": 502,
                }
            return build_virustotal_result(ip_str, ip_version, attributes)

        except requests.exceptions.Timeout:
            last_error = {
                "error": f"Network timeout while querying VirusTotal for {ip_str}.",
                "error_code": "TIMEOUT",
                "transient": True,
                "http_status": 504,
            }
            if attempt + 1 < max_attempts:
                time.sleep(0.6)
                continue
            return last_error
        except requests.exceptions.RequestException as exc:
            last_error = {
                "error": f"Network error while contacting VirusTotal: {str(exc)}",
                "error_code": "NETWORK_ERROR",
                "transient": True,
                "http_status": 502,
            }
            if attempt + 1 < max_attempts:
                time.sleep(0.6)
                continue
            return last_error
        except (ValueError, TypeError):
            return {
                "error": "Could not parse VirusTotal JSON response.",
                "error_code": "PARSE_ERROR",
                "http_status": 502,
            }

    return last_error or {"error": "Unexpected VirusTotal request failure.", "http_status": 502}


def investigate_ip(raw_ip: str) -> dict[str, Any]:
    cleaned = str(raw_ip).strip()
    timestamp = datetime.now(timezone.utc).isoformat()
    normalized_ip, ip_version = validate_ip_address(cleaned)
    if not normalized_ip or not ip_version:
        return {
            "ip": cleaned,
            "ip_version": None,
            "success": False,
            "error": "Invalid IP address format. Enter a valid IPv4 or IPv6 address.",
            "error_code": "INVALID_IP",
            "http_status": 400,
            "cyberint_summary": "UNKNOWN",
            "cyberint_summary_note": CYBERINT_SUMMARY_NOTE,
            "investigated_at": timestamp,
        }

    vt_result = check_virustotal_ip(normalized_ip, ip_version)
    if vt_result.get("error"):
        return {
            "ip": normalized_ip,
            "ip_version": ip_version,
            "success": False,
            "error": vt_result["error"],
            "error_code": vt_result.get("error_code", "VT_ERROR"),
            "rate_limited": bool(vt_result.get("rate_limited")),
            "retry_after": vt_result.get("retry_after"),
            "transient": bool(vt_result.get("transient")),
            "http_status": vt_result.get("http_status", 502),
            "cyberint_summary": "UNKNOWN",
            "cyberint_summary_note": CYBERINT_SUMMARY_NOTE,
            "country": vt_result.get("country", "Unknown"),
            "continent": vt_result.get("continent", "Unknown"),
            "as_label": vt_result.get("as_label", "Unknown"),
            "network": vt_result.get("network", "Unknown"),
            "owner": vt_result.get("owner", "Unknown"),
            "investigated_at": timestamp,
        }

    vt_result["success"] = True
    vt_result["investigated_at"] = timestamp
    return vt_result


def parse_excel_ips(file_bytes: bytes, filename: str) -> dict[str, Any]:
    if not file_bytes:
        raise ValueError("Uploaded file is empty.")
    workbook = load_workbook(io.BytesIO(file_bytes), read_only=True, data_only=True)
    try:
        sheet = workbook.active
        rows = list(sheet.iter_rows(values_only=True))
    finally:
        workbook.close()

    if not rows:
        raise ValueError("The uploaded Excel workbook is empty.")

    headers = [str(h).strip().lower() if h is not None else "" for h in rows[0]]
    col_index = next((i for i, h in enumerate(headers) if h in KNOWN_IP_HEADERS), 0)
    has_header = any(h in KNOWN_IP_HEADERS for h in headers)
    data_rows = rows[1:] if has_header else rows

    raw_values = [
        str(row[col_index]).strip()
        for row in data_rows
        if col_index < len(row) and row[col_index] is not None and str(row[col_index]).strip()
    ]
    if not raw_values:
        raise ValueError("No non-empty IP rows found in the selected column.")

    total_found = len(raw_values)
    truncated = total_found > MAX_BULK_IPS
    limited_values = raw_values[:MAX_BULK_IPS]

    # Deduplicate IPs in batch while preserving original order
    seen: set[str] = set()
    unique_values: list[str] = []
    duplicate_count = 0
    invalid_count = 0

    for val in limited_values:
        normalized_ip, _ = validate_ip_address(val)
        dedup_key = normalized_ip if normalized_ip else val.lower()
        if dedup_key in seen:
            duplicate_count += 1
            continue
        seen.add(dedup_key)
        if not normalized_ip:
            invalid_count += 1
        unique_values.append(normalized_ip or val)

    selected_column = headers[col_index] if has_header and headers[col_index] else "first column"

    return {
        "filename": filename,
        "selected_column": selected_column,
        "total_found": total_found,
        "imported_count": len(unique_values),
        "duplicate_count": duplicate_count,
        "invalid_count": invalid_count,
        "truncated": truncated,
        "ips": unique_values,
    }


def build_export_rows(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for r in results:
        rows.append(
            {
                "IP": r.get("ip", ""),
                "Country": r.get("country") or "Unknown",
                "Continent": r.get("continent") or "Unknown",
                "AS Label": r.get("as_label") or "Unknown",
                "Detection Ratio": r.get("detection_ratio") or ("Unavailable" if r.get("error") else "0/0 (0.00%)"),
                "Malicious": r.get("malicious") if r.get("malicious") is not None else "",
                "Suspicious": r.get("suspicious") if r.get("suspicious") is not None else "",
                "Harmless": r.get("harmless") if r.get("harmless") is not None else "",
                "Undetected": r.get("undetected") if r.get("undetected") is not None else "",
                "Community Reputation": r.get("community_reputation") if r.get("community_reputation") is not None else "",
                "CYBERINT Summary": r.get("cyberint_summary", "UNKNOWN"),
                "Status": r.get("error") or "OK",
            }
        )
    return rows


def generate_excel_bytes(results: list[dict[str, Any]]) -> bytes:
    rows = build_export_rows(results)
    if not rows:
        raise ValueError("No results available to export.")

    headers = list(rows[0].keys())
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "VirusTotal Results"
    sheet.append(headers)
    for row in rows:
        sheet.append([row.get(h) for h in headers])
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = sheet.dimensions
    for column_cells in sheet.columns:
        letter = column_cells[0].column_letter
        max_length = max(len(str(cell.value or "")) for cell in column_cells)
        sheet.column_dimensions[letter].width = min(max(max_length + 2, 12), 42)

    buffer = io.BytesIO()
    workbook.save(buffer)
    buffer.seek(0)
    return buffer.getvalue()


def generate_csv_bytes(results: list[dict[str, Any]]) -> bytes:
    rows = build_export_rows(results)
    if not rows:
        raise ValueError("No results available to export.")

    headers = list(rows[0].keys())
    text_stream = io.StringIO()
    writer = csv.DictWriter(text_stream, fieldnames=headers)
    writer.writeheader()
    writer.writerows(rows)
    return text_stream.getvalue().encode("utf-8-sig")


def generate_single_report_text(result: dict[str, Any]) -> str:
    timestamp = result.get("investigated_at") or result.get("created_at") or datetime.now(timezone.utc).isoformat()
    lines = [
        "CYBERINT – IP INTELLIGENCE REPORT",
        "=" * 48,
        f"IP Address: {result.get('ip', 'Unknown')}",
        f"IP Version: {result.get('ip_version', 'Unknown')}",
        f"Time (UTC): {timestamp}",
        "",
        "NETWORK & GEOLOCATION",
        "-" * 30,
        f"Country: {result.get('country', 'Unknown')}",
        f"Continent: {result.get('continent', 'Unknown')}",
        f"Autonomous System (AS) Label: {result.get('as_label', 'Unknown')}",
        f"Network: {result.get('network', 'Unknown')}",
        f"Owner: {result.get('owner', 'Unknown')}",
        "",
        "VIRUSTOTAL ANALYSIS (last_analysis_stats)",
        "-" * 30,
        f"VirusTotal Detection Ratio: {result.get('detection_ratio', 'Unavailable')}",
        f"Malicious Count: {result.get('malicious', 'N/A')}",
        f"Suspicious Count: {result.get('suspicious', 'N/A')}",
        f"Harmless Count: {result.get('harmless', 'N/A')}",
        f"Undetected Count: {result.get('undetected', 'N/A')}",
        f"Community Reputation: {result.get('community_reputation', 'N/A')}",
        f"Total Harmless Votes: {result.get('total_harmless_votes', 'N/A')}",
        f"Total Malicious Votes: {result.get('total_malicious_votes', 'N/A')}",
        "",
        "CYBERINT SUMMARY",
        "-" * 30,
        f"CYBERINT Summary: {result.get('cyberint_summary', 'UNKNOWN')}",
        f"Note: {result.get('cyberint_summary_note', CYBERINT_SUMMARY_NOTE)}",
    ]
    return "\n".join(lines)


def generate_single_report_json(result: dict[str, Any]) -> str:
    report = {
        "investigation_time_utc": result.get("investigated_at") or result.get("created_at") or datetime.now(timezone.utc).isoformat(),
        "ip": result.get("ip"),
        "ip_version": result.get("ip_version"),
        "country": result.get("country"),
        "continent": result.get("continent"),
        "as_label": result.get("as_label"),
        "network": result.get("network"),
        "owner": result.get("owner"),
        "detection_ratio": result.get("detection_ratio"),
        "malicious": result.get("malicious"),
        "suspicious": result.get("suspicious"),
        "harmless": result.get("harmless"),
        "undetected": result.get("undetected"),
        "last_analysis_stats": result.get("last_analysis_stats", {}),
        "community_reputation": result.get("community_reputation"),
        "total_harmless_votes": result.get("total_harmless_votes"),
        "total_malicious_votes": result.get("total_malicious_votes"),
        "cyberint_summary": result.get("cyberint_summary", "UNKNOWN"),
        "cyberint_summary_note": result.get("cyberint_summary_note", CYBERINT_SUMMARY_NOTE),
    }
    return json.dumps(report, indent=2, ensure_ascii=False)
