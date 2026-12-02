# CYBERINT – IOC INTELLIGENCE

A framework-free **HTML / CSS / Vanilla JavaScript** SOC threat-intelligence web application backed by **Python FastAPI** and **SQLite**, configured for direct **Vercel** deployment.

## Official VirusTotal Categories & CYBERINT Summary
CYBERINT queries VirusTotal API v3 (`/api/v3/ip_addresses/{ip}`) and reads `data.attributes.last_analysis_stats` directly without custom percentage thresholds or synthetic risk tiers:

- **MALICIOUS**: Engine count flagging the IP as malicious (`#FF4D6D` Red)
- **SUSPICIOUS**: Engine count flagging the IP as suspicious (`#FF8C42` Orange)
- **HARMLESS**: Engine count reporting the IP as harmless (`#00FF9C` Green)
- **UNDETECTED**: Engine count with no verdict (`#8CA3B8` Grey)
- **UNKNOWN**: Displayed when `last_analysis_stats` is missing or unavailable

### CYBERINT Summary Display Rule
**CYBERINT Summary** is a CYBERINT display rule based on official VirusTotal engine counts—**not** an official VirusTotal aggregate verdict:
1. `MALICIOUS` — if `malicious > 0`
2. `SUSPICIOUS` — if `suspicious > 0` and `malicious == 0`
3. `HARMLESS` — if `harmless > 0` and `malicious == 0` and `suspicious == 0`
4. `UNDETECTED` — if engine stats exist with no malicious, suspicious, or harmless detections
5. `UNKNOWN` — if analysis data is unavailable

## Features
- **Investigation**: Displays IP Address, IP Version (`IPv4`/`IPv6`), Country, Continent, Autonomous System (AS) Label, Network, Owner, VirusTotal Detection Ratio (e.g. `8/92 (8.70%)`), all four official category counts, Community Reputation, Total Harmless Votes, Total Malicious Votes, CYBERINT Summary, and JSON/TXT report downloads.
- **Bulk Analysis (up to 500 IPs)**: Import `.xlsx` files or paste IPs, validate IP addresses prior to API requests, deduplicate duplicate IPs in the same batch, handle HTTP 429 rate limits and transient errors safely, and export Excel (`.xlsx`) or CSV (`.csv`) with columns:
  `IP, Country, Continent, AS Label, Detection Ratio, Malicious, Suspicious, Harmless, Undetected, Community Reputation, CYBERINT Summary`
- **Dashboard**: Total IPs investigated, Total malicious detections, Total suspicious detections, Total harmless results, Total undetected results, Category distribution chart, Recent investigations, and Most frequently investigated IPs.
- **History**: Search by IP address, filter by category, sort by date, inspect full investigation details, and persist history across refreshes/restarts in SQLite.

## Project Structure
```text
├── api/
│   ├── index.py            # FastAPI entrypoint (Vercel Python Function & local server)
│   └── _lib/
│       ├── database.py     # SQLite persistence (/tmp/cyberint.db on Vercel, ./data/cyberint.db locally)
│       └── vt_service.py   # VirusTotal v3 IP client, validation, stats parser, Excel/CSV & report builders
├── static/
│   ├── index.html          # Semantic HTML5 shell
│   ├── styles.css          # Dark navy & green SOC styling
│   └── app.js              # Pure Vanilla JavaScript client
├── requirements.txt        # Python dependencies
├── vercel.json             # Vercel static hosting + Python Function routing
├── .env.example            # Environment variable template (VT_API_KEY)
└── README.md
```

## Local Development
1. Create and activate a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
   ```
2. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Set `VT_API_KEY` in `.env` (or export it in your shell):
   ```env
   VT_API_KEY=your_actual_virustotal_api_key
   ```
4. Start the FastAPI server:
   ```bash
   uvicorn api.index:app --host 0.0.0.0 --port 3000 --reload
   ```
5. Open `http://localhost:3000`.

## Vercel Deployment
1. Deploy the project directly to Vercel (`vercel --prod` or via Git integration).
2. Set the single required environment variable in **Vercel Project Settings → Environment Variables**:
   - `VT_API_KEY` = your VirusTotal API key
3. `vercel.json` serves `static/` via Vercel's CDN and routes `/api/*` to the FastAPI Python Function at `api/index.py`.

> **Database Persistence Note**: On single-instance local/VPS deployments, history persists to `./data/cyberint.db`. On Vercel Serverless Functions, `/var/task` is read-only, so `api/_lib/database.py` automatically uses `/tmp/cyberint.db` (ephemeral across cold starts). For durable multi-instance production persistence on Vercel, connect a managed PostgreSQL/LibSQL database (such as Neon, Supabase, or Turso) and swap the connection layer in `api/_lib/database.py`.
