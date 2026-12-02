import os
import re
import sys
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# Ensure imports work whether executed from project root (api.index:app)
# or from inside api/ (Vercel Python runtime).
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from _lib.database import (  # noqa: E402
    clear_history,
    delete_history_item,
    get_dashboard_summary,
    get_history_item,
    init_db,
    list_history,
    save_investigation,
)
from _lib.vt_service import (  # noqa: E402
    generate_csv_bytes,
    generate_excel_bytes,
    generate_single_report_json,
    generate_single_report_text,
    get_vt_api_key,
    investigate_ip,
    parse_excel_ips,
    validate_ip_address,
)

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB

app = FastAPI(
    title="CYBERINT – IOC Intelligence API",
    description="VirusTotal v3 IP intelligence backend powered by FastAPI and SQLite.",
    version="2.0.0",
)


class SingleInvestigateRequest(BaseModel):
    ip: str = Field(..., min_length=1, max_length=128)


class BatchInvestigateRequest(BaseModel):
    ips: list[str] = Field(..., min_length=1, max_length=20)
    start_index: int = Field(default=1, ge=1)


class ExportResultsRequest(BaseModel):
    format: str = Field(default="xlsx", pattern="^(xlsx|csv)$")
    results: list[dict[str, Any]] = Field(..., min_length=1, max_length=500)


class ReportExportRequest(BaseModel):
    format: str = Field(default="json", pattern="^(json|txt)$")
    result: dict[str, Any]


def _should_persist_result(result: dict[str, Any]) -> bool:
    return bool(result.get("success") and result.get("analysis_available") and not result.get("error"))


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/api/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "vt_configured": bool(get_vt_api_key()),
    }


@app.post("/api/investigate")
def api_investigate_single(payload: SingleInvestigateRequest) -> JSONResponse:
    result = investigate_ip(payload.ip)
    if not result.get("success"):
        status_code = int(result.get("http_status") or 400)
        return JSONResponse(status_code=status_code, content=result)
    if _should_persist_result(result):
        result["id"] = save_investigation(result)
    return JSONResponse(status_code=200, content=result)


@app.post("/api/investigate/batch")
def api_investigate_batch(payload: BatchInvestigateRequest) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    batch_cache: dict[str, dict[str, Any]] = {}
    rate_limited = False
    retry_after = None

    for offset, raw_ip in enumerate(payload.ips):
        bulk_index = payload.start_index + offset
        normalized_ip, _ = validate_ip_address(raw_ip)

        # Avoid duplicate VirusTotal API requests for duplicate IPs in the same batch
        if normalized_ip and normalized_ip in batch_cache:
            cached = dict(batch_cache[normalized_ip])
            cached["bulk_index"] = bulk_index
            cached["deduplicated"] = True
            results.append(cached)
            continue

        result = investigate_ip(raw_ip)
        result["bulk_index"] = bulk_index

        if result.get("rate_limited"):
            rate_limited = True
            retry_after = result.get("retry_after") or 15

        if _should_persist_result(result):
            result["id"] = save_investigation(result)
            if normalized_ip:
                batch_cache[normalized_ip] = dict(result)

        results.append(result)

    return {
        "results": results,
        "rate_limited": rate_limited,
        "retry_after": retry_after,
    }


@app.post("/api/bulk/parse")
async def api_bulk_parse(file: UploadFile = File(...)) -> dict[str, Any]:
    filename = file.filename or "upload.xlsx"
    if not filename.lower().endswith(".xlsx"):
        raise HTTPException(status_code=400, detail="Please upload an Excel .xlsx file.")
    content = await file.read()
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=400, detail="Excel file exceeds 5 MB size limit.")
    try:
        return parse_excel_ips(content, filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not read Excel workbook: {exc}") from exc


@app.post("/api/bulk/export")
def api_bulk_export(payload: ExportResultsRequest) -> Response:
    try:
        if payload.format == "xlsx":
            data = generate_excel_bytes(payload.results)
            return Response(
                content=data,
                media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                headers={"Content-Disposition": 'attachment; filename="cyberint_virustotal_results.xlsx"'},
            )
        data = generate_csv_bytes(payload.results)
        return Response(
            content=data,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="cyberint_virustotal_results.csv"'},
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/report/export")
def api_report_export(payload: ReportExportRequest) -> Response:
    ip_name = str(payload.result.get("ip", "report"))
    safe_ip = re.sub(r"[^a-zA-Z0-9_.-]", "_", ip_name)[:64] or "ip"
    if payload.format == "json":
        content = generate_single_report_json(payload.result)
        return Response(
            content=content.encode("utf-8"),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="IP_Report_{safe_ip}.json"'},
        )
    content = generate_single_report_text(payload.result)
    return Response(
        content=content.encode("utf-8"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="IP_Report_{safe_ip}.txt"'},
    )


@app.get("/api/dashboard")
def api_dashboard() -> dict[str, Any]:
    return get_dashboard_summary()


@app.get("/api/history")
def api_history(
    q: str = Query(default="", max_length=120),
    category: str = Query(default="ALL", max_length=20),
    sort: str = Query(default="desc", pattern="^(asc|desc)$"),
    limit: int = Query(default=500, ge=1, le=1000),
) -> dict[str, Any]:
    items = list_history(query=q, category=category, sort_order=sort, limit=limit)
    return {"items": items, "count": len(items)}


@app.get("/api/history/{item_id}")
def api_history_detail(item_id: int) -> dict[str, Any]:
    item = get_history_item(item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Investigation record not found.")
    return item


@app.delete("/api/history/{item_id}")
def api_history_delete_one(item_id: int) -> dict[str, Any]:
    deleted = delete_history_item(item_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Investigation record not found.")
    return {"deleted": True, "id": item_id}


@app.delete("/api/history")
def api_history_clear() -> dict[str, Any]:
    removed = clear_history()
    return {"cleared": True, "removed_count": removed}


# Serve static frontend locally when `static/` exists (on Vercel, CDN serves `static/`).
STATIC_DIR = os.path.join(PROJECT_ROOT, "static")
if os.path.isdir(STATIC_DIR):
    @app.get("/", include_in_schema=False)
    def serve_index() -> FileResponse:
        return FileResponse(os.path.join(STATIC_DIR, "index.html"))

    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")
