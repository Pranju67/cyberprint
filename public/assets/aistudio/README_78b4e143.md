# VirusTotal IOC Intelligence Platform (No Pandas)

A Windows-friendly Python GUI for single and bulk IOC investigation using **VirusTotal only**. AbuseIPDB has been completely removed.

## Features
- Investigate IP addresses, domains, MD5, SHA-1 and SHA-256 hashes.
- Import an Excel `.xlsx` file containing up to **500 IOCs**.
- Select an `IOC`, `IP`, `Address`, `Domain`, `Hash`, or `Indicator` column; if none exists, the first column is used.
- Export completed bulk results as either Excel `.xlsx` or CSV `.csv`.
- Export includes the raw VirusTotal malicious detection count. For a result of **8/92**, `VT Score (Malicious Detections)` is **8**, `VT Total Engines` is **92**, and the detection percentage is calculated separately.
- Dashboard, session history, and per-IOC JSON/TXT reports.
- Uses `openpyxl` and native CustomTkinter widgets; no pandas or matplotlib.

## Setup (Windows PowerShell)
1. Extract the ZIP file.
2. Open PowerShell in the extracted project folder.
3. Create and activate a virtual environment:
   ```powershell
   py -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
4. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
5. Copy `.env.example` to `.env` and add your VirusTotal API key:
   ```env
   VT_API_KEY=your_actual_virustotal_api_key
   ```
6. Start the GUI:
   ```powershell
   python gui.py
   ```

## Bulk workflow
1. Prepare an Excel workbook with one IOC per row under a column named `IOC` (or `IP`, `Address`, `Domain`, `Hash`, `Indicator`).
2. In the app, open **Bulk Analysis** and choose **Import Excel**.
3. Click **Run Bulk Investigation**.
4. When completed, choose **Export Results (Excel)** or **Export Results (CSV)**.

## Score meaning
- `VT Score (Malicious Detections)`: raw number of VirusTotal engines marking the IOC malicious. Example: 8/92 gives a score of **8**.
- `VT Total Engines`: total engines reporting.
- `VT Detection Percentage`: `(malicious detections / total engines) × 100`.
- `Risk Score (0-100)`: same VirusTotal-only percentage, rounded to two decimals.
- Levels: Low <20, Medium <40, High <70, Critical >=70.

## Important notes
- The application makes VirusTotal API requests for each IOC. Investigating 500 IOCs may take time and can hit your account's API rate limits or daily quota. If VirusTotal returns HTTP 429, the affected row records a rate-limit message; wait and retry later.
- An IOC not present in VirusTotal may return `IOC not found in VirusTotal`.
- Keep `.env` private and do not share your API key.
- Results are automated threat-intelligence indicators, not a final determination that a system is compromised.


History is now stored persistently in `reports/history.json` and displays the detailed VirusTotal investigation fields for each saved IOC. Keep the `reports` folder with the application to retain history.
