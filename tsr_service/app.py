import base64
import crypt
import csv
import hashlib
import hmac
import html as html_mod
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

import requests
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response

app = FastAPI()

POSTGREST_URL = os.environ.get("POSTGREST_URL", "http://postgrest:3000")
TSR_REPORTS_DIR = Path("/app/tsrReports")
DASHBOARD_DIR = Path("/app/dashboard")
ASSETS_DIR = Path("/app/assets")
SIGNATURES_DIR = ASSETS_DIR / "signatures"
BRANDS_DIR = ASSETS_DIR / "brands"
BRAND_DOCS_DIR = ASSETS_DIR / "brandDocs"
MODEL_DOCS_DIR = ASSETS_DIR / "modelDocs"
DEVICES_IMAGES_DIR = ASSETS_DIR / "devices"
SPARE_IMAGES_DIR = ASSETS_DIR / "spareParts"
MODEL_IMAGES_DIR = ASSETS_DIR / "models"
HTPASSWD_PATH = Path("/app/.htpasswd")

VALID_USER_TYPES = {"super_admin", "admin", "user", "client", "contractor"}
VALID_STAMPS = {"stamps/chyromedStamp.png", "stamps/adibStamp.png"}
DEFAULT_STAMP = "stamps/chyromedStamp.png"
SESSION_COOKIE = "chyromed_session"
SESSION_TTL = 7 * 24 * 3600
SESSION_SECRET_PATH = Path("/app/.session_secret")


def get_session_secret() -> bytes:
    if SESSION_SECRET_PATH.exists():
        return SESSION_SECRET_PATH.read_bytes().strip()
    sec = secrets.token_hex(32).encode("utf-8")
    SESSION_SECRET_PATH.write_bytes(sec)
    return sec


def create_session_token(username: str) -> str:
    exp = int(time.time()) + SESSION_TTL
    payload = base64.urlsafe_b64encode(f"{username}|{exp}".encode("utf-8")).decode("ascii")
    sig = hmac.new(get_session_secret(), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_session_token(token: str) -> Optional[str]:
    if not token or "." not in token:
        return None
    try:
        payload, sig = token.rsplit(".", 1)
        expected = hmac.new(get_session_secret(), payload.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        decoded = base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8")
        username, exp_str = decoded.rsplit("|", 1)
        if int(exp_str) < int(time.time()):
            return None
        return username
    except Exception:
        return None

_pdf_locks: Dict[int, threading.Lock] = {}
_pdf_locks_guard = threading.Lock()
_pdf_threads: Dict[int, threading.Thread] = {}


def get_client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for") or request.headers.get("x-real-ip") or ""
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else ""


def write_audit_log(
    user_id: Optional[int],
    user_name: str,
    user_type: Optional[str],
    category: str,
    action: str,
    entity_type: Optional[str] = None,
    entity_id: Optional[str] = None,
    entity_label: Optional[str] = None,
    details: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> None:
    payload = {
        "user_id": user_id,
        "user_name": user_name or "unknown",
        "user_type": user_type,
        "category": category,
        "action": action,
        "entity_type": entity_type,
        "entity_id": str(entity_id) if entity_id is not None else None,
        "entity_label": entity_label,
        "details": details,
        "ip_address": ip_address,
    }
    def _send():
        try:
            requests.post(f"{POSTGREST_URL}/activity_logs", json=payload, timeout=5)
        except Exception:
            pass
    threading.Thread(target=_send, daemon=True).start()


def log_from_request(
    request: Request,
    category: str,
    action: str,
    entity_type: Optional[str] = None,
    entity_id: Optional[str] = None,
    entity_label: Optional[str] = None,
    details: Optional[str] = None,
    caller: Optional[dict] = None,
) -> None:
    try:
        c = caller or get_caller(request)
    except Exception:
        c = {"id": None, "name": "anonymous", "user_type": None}
    write_audit_log(
        c.get("id"),
        c.get("name") or "unknown",
        c.get("user_type"),
        category,
        action,
        entity_type=entity_type,
        entity_id=entity_id,
        entity_label=entity_label,
        details=details,
        ip_address=get_client_ip(request),
    )


def get_tsr_lock(tsr_id: int) -> threading.Lock:
    with _pdf_locks_guard:
        if tsr_id not in _pdf_locks:
            _pdf_locks[tsr_id] = threading.Lock()
        return _pdf_locks[tsr_id]


def sanitize_name(text: str, max_len: int = 80) -> str:
    s = re.sub(r'[\\/:*?"<>|]+', "-", text or "")
    s = re.sub(r"\s+", " ", s).strip(" .")
    return s[:max_len].strip()


def fetch_tsr(tsr_id: int) -> dict:
    url = (
        f"{POSTGREST_URL}/technical_service_reports"
        f"?id=eq.{tsr_id}&select=*,tsr_devices(*),tsr_attachments(*),locations_customers(name,address),users:users!technical_service_reports_created_by_user_id_fkey(id,name,user_type,signature_path,can_use_stamp,stamp_path)"
    )
    r = requests.get(url, timeout=10)
    r.raise_for_status()
    rows = r.json()
    if not rows:
        raise HTTPException(status_code=404, detail="TSR not found")
    return rows[0]


def get_tsr_folder(tsr: dict) -> Path:
    report_no = sanitize_name(tsr.get("report_no") or f"TSR-{tsr['id']}", 40)
    client_name = sanitize_name(
        tsr.get("customer_name")
        or (tsr.get("locations_customers") or {}).get("name")
        or "NoClient",
        50,
    )
    devs = sorted(tsr.get("tsr_devices") or [], key=lambda d: d.get("sort_order") or 0)
    if devs:
        dev_str = ", ".join(
            filter(None, [d.get("equipment_name") or d.get("serial_number") for d in devs])
        )
    else:
        dev_str = tsr.get("equipment_name") or tsr.get("serial_number") or "NoDevice"
    dev_str = sanitize_name(dev_str, 70)
    folder_name = sanitize_name(f"{report_no} {client_name} {dev_str}", 180)
    folder = TSR_REPORTS_DIR / folder_name
    (folder / "attachments").mkdir(parents=True, exist_ok=True)
    return folder


def generate_pdf_file(tsr_id: int) -> Path:
    with get_tsr_lock(tsr_id):
        tsr = fetch_tsr(tsr_id)
        folder = get_tsr_folder(tsr)
        report_no = sanitize_name(tsr.get("report_no") or f"TSR-{tsr_id}", 40)
        pdf_path = folder / f"{report_no}.pdf"

        render_url = f"http://127.0.0.1:5000/tsr.html?tsr_id={tsr_id}&local=1"
        cmd = [
            "chromium",
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-pdf-header-footer",
            f"--print-to-pdf={pdf_path}",
            render_url,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        if proc.returncode != 0 or not pdf_path.exists():
            raise HTTPException(
                status_code=500,
                detail=f"Chromium PDF failed: {proc.stderr or proc.stdout}",
            )

        rel_path = str(pdf_path.relative_to(TSR_REPORTS_DIR))
        requests.patch(
            f"{POSTGREST_URL}/technical_service_reports?id=eq.{tsr_id}",
            json={"pdf_path": rel_path},
            timeout=10,
        )
        return pdf_path


def start_pdf_thread(tsr_id: int) -> None:
    def _worker():
        try:
            generate_pdf_file(tsr_id)
        except Exception as exc:
            print(f"Background PDF generation failed for TSR {tsr_id}: {exc}", flush=True)

    t = threading.Thread(target=_worker, daemon=True)
    with _pdf_locks_guard:
        _pdf_threads[tsr_id] = t
    t.start()


@app.post("/tsr/{tsr_id}/attachments")
async def upload_attachments(tsr_id: int, request: Request, files: List[UploadFile] = File(...)):
    tsr = fetch_tsr(tsr_id)
    folder = get_tsr_folder(tsr)
    att_dir = folder / "attachments"
    saved = []

    for f in files:
        orig_name = sanitize_name(Path(f.filename or "image.jpg").name, 100)
        if not orig_name:
            orig_name = "image.jpg"
        dest = att_dir / orig_name
        if dest.exists():
            stem, suf = dest.stem, dest.suffix
            idx = 1
            while (att_dir / f"{stem}_{idx}{suf}").exists():
                idx += 1
            dest = att_dir / f"{stem}_{idx}{suf}"

        with dest.open("wb") as out:
            shutil.copyfileobj(f.file, out)

        rel_path = str(dest.relative_to(TSR_REPORTS_DIR))
        r = requests.post(
            f"{POSTGREST_URL}/tsr_attachments",
            headers={"Prefer": "return=representation"},
            json={"tsr_id": tsr_id, "file_name": dest.name, "file_path": rel_path},
            timeout=10,
        )
        r.raise_for_status()
        saved.extend(r.json())

    if saved:
        log_from_request(request, "TSR", "Attachment Uploaded", "tsr", tsr_id, tsr.get("report_no"), f"{len(saved)} image(s): {', '.join(s['file_name'] for s in saved)}")
    return {"uploaded": saved}


@app.get("/tsr/{tsr_id}/attachments/{file_name}")
def get_attachment(tsr_id: int, file_name: str):
    tsr = fetch_tsr(tsr_id)
    for att in tsr.get("tsr_attachments") or []:
        if att.get("file_name") == file_name:
            p = TSR_REPORTS_DIR / att["file_path"]
            if p.exists():
                return FileResponse(p)
    folder = get_tsr_folder(tsr)
    p = folder / "attachments" / Path(file_name).name
    if p.exists():
        return FileResponse(p)
    raise HTTPException(status_code=404, detail="Attachment not found")


@app.delete("/tsr/{tsr_id}/attachments/{att_id}")
def delete_attachment(tsr_id: int, att_id: int, request: Request):
    r = requests.get(
        f"{POSTGREST_URL}/tsr_attachments?id=eq.{att_id}&tsr_id=eq.{tsr_id}",
        timeout=10,
    )
    r.raise_for_status()
    rows = r.json()
    if rows:
        p = TSR_REPORTS_DIR / rows[0]["file_path"]
        if p.exists():
            p.unlink()
        requests.delete(
            f"{POSTGREST_URL}/tsr_attachments?id=eq.{att_id}", timeout=10
        ).raise_for_status()
        log_from_request(request, "TSR", "Attachment Deleted", "tsr", tsr_id, f"TSR #{tsr_id}", rows[0].get("file_name"))
    return {"deleted": att_id}


@app.post("/tsr/{tsr_id}/generate-pdf")
def api_generate_pdf(tsr_id: int):
    start_pdf_thread(tsr_id)
    return {"status": "queued", "tsr_id": tsr_id}


@app.get("/tsr/{tsr_id}/pdf")
def download_pdf(tsr_id: int, request: Request):
    with _pdf_locks_guard:
        t = _pdf_threads.get(tsr_id)
    if t and t.is_alive():
        t.join(timeout=45)
    tsr = fetch_tsr(tsr_id)
    pdf_rel = tsr.get("pdf_path")
    pdf_path = (TSR_REPORTS_DIR / pdf_rel) if pdf_rel else None
    if not pdf_path or not pdf_path.exists():
        pdf_path = generate_pdf_file(tsr_id)
    log_from_request(request, "TSR", "Downloaded TSR PDF", "tsr", tsr_id, tsr.get("report_no"), pdf_path.name)
    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename=pdf_path.name,
        headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
    )


@app.post("/tsr/{tsr_id}/signed-image")
async def upload_signed_tsr_image(tsr_id: int, request: Request, file: UploadFile = File(...)):
    caller = get_caller(request)
    if caller.get("user_type") == "client":
        raise HTTPException(status_code=403, detail="Clients cannot upload signed TSR images.")
    tsr = fetch_tsr(tsr_id)
    folder = get_tsr_folder(tsr)
    report_no = sanitize_name(tsr.get("report_no") or f"TSR-{tsr_id}", 40)
    ext = Path(file.filename or "signed.jpg").suffix.lower()
    if ext not in (".png", ".jpg", ".jpeg", ".webp"):
        ext = ".jpg"
    dest = folder / f"signed_{report_no}{ext}"

    old_rel = tsr.get("signed_tsr_path")
    if old_rel:
        old_p = TSR_REPORTS_DIR / old_rel
        if old_p.exists() and old_p != dest:
            try:
                old_p.unlink()
            except OSError:
                pass

    with dest.open("wb") as out:
        shutil.copyfileobj(file.file, out)
    os.chmod(dest, 0o644)

    rel_path = str(dest.relative_to(TSR_REPORTS_DIR))
    requests.patch(
        f"{POSTGREST_URL}/technical_service_reports?id=eq.{tsr_id}",
        json={"signed_tsr_path": rel_path},
        timeout=10,
    ).raise_for_status()
    log_from_request(request, "TSR", "Signed TSR Uploaded", "tsr", tsr_id, tsr.get("report_no"), dest.name, caller=caller)
    return {"signed_tsr_path": rel_path}


@app.get("/tsr/{tsr_id}/signed-image")
def get_signed_tsr_image(tsr_id: int, request: Request, download: bool = False):
    tsr = fetch_tsr(tsr_id)
    rel = tsr.get("signed_tsr_path")
    if not rel:
        raise HTTPException(status_code=404, detail="Signed TSR image not found")
    p = TSR_REPORTS_DIR / rel
    if not p.exists():
        raise HTTPException(status_code=404, detail="Signed TSR image file missing")
    if download:
        log_from_request(request, "TSR", "Downloaded Signed TSR", "tsr", tsr_id, tsr.get("report_no"), p.name)
        return FileResponse(p, filename=p.name, headers={"Cache-Control": "no-store"})
    return FileResponse(p, headers={"Cache-Control": "no-store"})


def hash_password(plain: str) -> str:
    return crypt.crypt(plain, crypt.mksalt(crypt.METHOD_SHA512))


def sync_htpasswd() -> None:
    r = requests.get(
        f"{POSTGREST_URL}/users?enabled=eq.true&select=name,password_hash&order=id.asc",
        timeout=10,
    )
    r.raise_for_status()
    lines = [f"{u['name']}:{u['password_hash']}" for u in r.json()]
    HTPASSWD_PATH.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def save_signature_file(username: str, sig: UploadFile) -> str:
    SIGNATURES_DIR.mkdir(parents=True, exist_ok=True)
    safe = sanitize_name(username, 40).replace(" ", "_") or "user"
    dest = SIGNATURES_DIR / f"{safe}.png"
    with dest.open("wb") as out:
        shutil.copyfileobj(sig.file, out)
    os.chmod(dest, 0o644)
    return f"signatures/{dest.name}"


def get_auth_username(request: Request) -> Optional[str]:
    cookie_tok = request.cookies.get(SESSION_COOKIE)
    if cookie_tok:
        u = verify_session_token(cookie_tok)
        if u:
            return u
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth.split(" ", 1)[1]).decode("utf-8")
            user, pw = decoded.split(":", 1)
            r = requests.get(
                f"{POSTGREST_URL}/users?name=eq.{requests.utils.quote(user)}&enabled=eq.true&select=name,password_hash",
                timeout=10,
            )
            r.raise_for_status()
            rows = r.json()
            if rows and hmac.compare_digest(crypt.crypt(pw, rows[0]["password_hash"]), rows[0]["password_hash"]):
                return rows[0]["name"]
        except Exception:
            return None
    return None


@app.post("/auth/login")
async def auth_login(request: Request):
    data = await request.json()
    email = (data.get("email") or "").strip()
    password = data.get("password") or ""
    if not email or not password:
        raise HTTPException(status_code=401, detail="Invalid email or password")

    r = requests.get(
        f"{POSTGREST_URL}/users?email=ilike.{requests.utils.quote(email)}&select=id,name,email,password_hash,user_type,enabled,client_location_id",
        timeout=10,
    )
    r.raise_for_status()
    rows = r.json()
    if not rows:
        write_audit_log(None, email, None, "Auth", "Login Failed", "user", None, email, "Email not found", get_client_ip(request))
        raise HTTPException(status_code=401, detail="Invalid email or password")
    u = rows[0]
    if not u.get("enabled"):
        write_audit_log(u.get("id"), u.get("name"), u.get("user_type"), "Auth", "Login Failed", "user", u.get("id"), u.get("email"), "Account disabled", get_client_ip(request))
        raise HTTPException(status_code=403, detail="Account is disabled")
    if not hmac.compare_digest(crypt.crypt(password, u["password_hash"]), u["password_hash"]):
        write_audit_log(u.get("id"), u.get("name"), u.get("user_type"), "Auth", "Login Failed", "user", u.get("id"), u.get("email"), "Wrong password", get_client_ip(request))
        raise HTTPException(status_code=401, detail="Invalid email or password")

    write_audit_log(u.get("id"), u.get("name"), u.get("user_type"), "Auth", "Login", "user", u.get("id"), u.get("email"), "Logged in", get_client_ip(request))
    token = create_session_token(u["name"])
    resp = JSONResponse({"ok": True, "name": u["name"], "user_type": u["user_type"]})
    resp.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=SESSION_TTL,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return resp


@app.post("/auth/logout")
def auth_logout(request: Request):
    log_from_request(request, "Auth", "Logout", "user", None, None, "Logged out")
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(key=SESSION_COOKIE, path="/")
    return resp


@app.get("/auth/verify")
def auth_verify(request: Request):
    username = get_auth_username(request)
    if not username:
        raise HTTPException(status_code=401, detail="Unauthorized")
    r = requests.get(
        f"{POSTGREST_URL}/users?name=eq.{requests.utils.quote(username)}&enabled=eq.true&select=name",
        timeout=10,
    )
    r.raise_for_status()
    if not r.json():
        raise HTTPException(status_code=401, detail="Unauthorized")
    return Response(status_code=200, headers={"X-Auth-User": username})


def get_caller(request: Request) -> dict:
    username = get_auth_username(request)
    if not username:
        raise HTTPException(status_code=401, detail="Not authenticated")
    r = requests.get(
        f"{POSTGREST_URL}/users?name=eq.{requests.utils.quote(username)}"
        f"&select=id,name,email,phone_number,user_type,enabled,signature_path,can_use_stamp,stamp_path,client_location_id,contractor_clients(location_customer_id),contractor_devices(device_id),client_user_clients(location_customer_id)",
        timeout=10,
    )
    r.raise_for_status()
    rows = r.json()
    if not rows:
        return {"name": username, "user_type": "super_admin", "enabled": True, "client_location_id": None, "allowed_client_ids": [], "allowed_device_ids": []}
    u = rows[0]
    contractor_cids = [x["location_customer_id"] for x in (u.pop("contractor_clients", None) or [])]
    client_cids = [x["location_customer_id"] for x in (u.pop("client_user_clients", None) or [])]
    if u.get("user_type") == "client":
        if u.get("client_location_id") and u["client_location_id"] not in client_cids:
            client_cids.insert(0, u["client_location_id"])
        u["allowed_client_ids"] = client_cids
    else:
        u["allowed_client_ids"] = contractor_cids
    u["allowed_device_ids"] = [x["device_id"] for x in (u.pop("contractor_devices", None) or [])]
    return u


@app.get("/me")
def get_me(request: Request):
    return get_caller(request)


@app.post("/audit-logs")
async def create_audit_log_entry(request: Request):
    caller = get_caller(request)
    body = await request.json()
    cat = (body.get("category") or "System").strip()
    act = (body.get("action") or "Action").strip()
    write_audit_log(
        caller.get("id"),
        caller.get("name") or "unknown",
        caller.get("user_type"),
        cat,
        act,
        entity_type=body.get("entity_type"),
        entity_id=body.get("entity_id"),
        entity_label=body.get("entity_label"),
        details=body.get("details"),
        ip_address=get_client_ip(request),
    )
    return {"ok": True}


@app.get("/audit-logs")
def list_audit_logs(
    request: Request,
    category: str = "all",
    user_name: str = "all",
    date_from: str = "",
    date_to: str = "",
    q: str = "",
    limit: int = 500,
):
    caller = get_caller(request)
    if caller.get("user_type") not in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="Only Super Admin or Admin can view activity logs.")

    url = f"{POSTGREST_URL}/activity_logs?select=*&order=id.desc&limit={min(max(limit, 1), 2000)}"
    if category != "all":
        url += f"&category=eq.{requests.utils.quote(category)}"
    if user_name != "all":
        url += f"&user_name=eq.{requests.utils.quote(user_name)}"
    if date_from.strip():
        url += f"&created_at=gte.{requests.utils.quote(date_from.strip() + 'T00:00:00Z')}"
    if date_to.strip():
        url += f"&created_at=lte.{requests.utils.quote(date_to.strip() + 'T23:59:59Z')}"

    r = requests.get(url, timeout=15)
    r.raise_for_status()
    rows = r.json()
    q_low = q.strip().lower()
    if q_low:
        rows = [
            x for x in rows
            if q_low in " ".join(filter(None, [
                x.get("user_name"), x.get("user_type"), x.get("category"),
                x.get("action"), x.get("entity_type"), x.get("entity_label"),
                x.get("details"), x.get("ip_address")
            ])).lower()
        ]
    return rows


WHITE_LABEL_DEFAULTS = {
    "brand_name": "Chyromed Works",
    "company_name": "Chyromed Works Sdn Bhd (1291717-V)",
    "company_address": "39 3, Jalan Medan Setia 1, Bukit Damansara, 50490 Kuala Lumpur, Wilayah Persekutuan Kuala Lumpur",
    "primary_color": "#009b86",
    "logo_filename": "chyromed.jpg",
}


def _normalize_hex_color(val: Optional[str]) -> str:
    s = (val or "").strip()
    if len(s) == 7 and s.startswith("#") and all(c in "0123456789abcdefABCDEF" for c in s[1:]):
        return s.lower()
    return WHITE_LABEL_DEFAULTS["primary_color"]


def _darken_hex(hex_color: str, factor: float = 0.78) -> str:
    h = _normalize_hex_color(hex_color).lstrip("#")
    r = max(0, min(255, int(int(h[0:2], 16) * factor)))
    g = max(0, min(255, int(int(h[2:4], 16) * factor)))
    b = max(0, min(255, int(int(h[4:6], 16) * factor)))
    return f"#{r:02x}{g:02x}{b:02x}"


def get_white_label_config() -> dict:
    cfg = dict(WHITE_LABEL_DEFAULTS)
    try:
        r = requests.get(f"{POSTGREST_URL}/white_label_settings?id=eq.1&limit=1", timeout=5)
        if r.ok:
            rows = r.json()
            if rows:
                row = rows[0]
                cfg["brand_name"] = (row.get("brand_name") or "").strip() or WHITE_LABEL_DEFAULTS["brand_name"]
                cfg["company_name"] = (row.get("company_name") or "").strip() or WHITE_LABEL_DEFAULTS["company_name"]
                cfg["company_address"] = (row.get("company_address") or "").strip() or WHITE_LABEL_DEFAULTS["company_address"]
                cfg["primary_color"] = _normalize_hex_color(row.get("primary_color"))
                logo_fn = (row.get("logo_filename") or "").strip() or WHITE_LABEL_DEFAULTS["logo_filename"]
                if (ASSETS_DIR / logo_fn).exists():
                    cfg["logo_filename"] = logo_fn
    except Exception:
        pass
    cfg["logo_url"] = f"/assets/{cfg['logo_filename']}"
    return cfg


@app.get("/white-label")
def read_white_label():
    return get_white_label_config()


@app.post("/white-label")
async def update_white_label(
    request: Request,
    brand_name: str = Form(""),
    company_name: str = Form(""),
    company_address: str = Form(""),
    primary_color: str = Form("#009b86"),
    reset: str = Form("false"),
    logo: Optional[UploadFile] = File(None),
):
    caller = get_caller(request)
    if caller.get("user_type") != "super_admin":
        raise HTTPException(status_code=403, detail="Only Super Admin can update white-label settings.")

    is_reset = reset.strip().lower() in ("1", "true", "yes")
    if is_reset:
        payload = dict(WHITE_LABEL_DEFAULTS)
    else:
        cur = get_white_label_config()
        new_logo = cur["logo_filename"]
        if logo is not None and logo.filename:
            ext = Path(logo.filename).suffix.lower() or ".png"
            if ext not in (".png", ".jpg", ".jpeg", ".webp", ".svg"):
                raise HTTPException(status_code=400, detail="Logo must be PNG, JPG, WEBP, or SVG.")
            raw = await logo.read()
            if not raw:
                raise HTTPException(status_code=400, detail="Uploaded logo is empty.")
            new_logo = f"white_label_{int(datetime.now().timestamp())}{ext}"
            (ASSETS_DIR / new_logo).write_bytes(raw)
        payload = {
            "brand_name": brand_name.strip() or WHITE_LABEL_DEFAULTS["brand_name"],
            "company_name": company_name.strip() or WHITE_LABEL_DEFAULTS["company_name"],
            "company_address": company_address.strip() or WHITE_LABEL_DEFAULTS["company_address"],
            "primary_color": _normalize_hex_color(primary_color),
            "logo_filename": new_logo,
        }

    payload["updated_at"] = datetime.now().isoformat()
    r = requests.patch(f"{POSTGREST_URL}/white_label_settings?id=eq.1", json=payload, timeout=10)
    if not r.ok or not r.text:
        pass
    r_check = requests.get(f"{POSTGREST_URL}/white_label_settings?id=eq.1&limit=1", timeout=5)
    if r_check.ok and not r_check.json():
        requests.post(f"{POSTGREST_URL}/white_label_settings", json={"id": 1, **payload}, timeout=10).raise_for_status()
    else:
        r.raise_for_status()

    action = "White Label Reset" if is_reset else "White Label Updated"
    details = f"Brand={payload['brand_name']}, Company={payload['company_name']}, Color={payload['primary_color']}, Logo={payload['logo_filename']}"
    log_from_request(request, "Settings", action, "white_label", 1, payload["brand_name"], details, caller=caller)
    return get_white_label_config()


@app.post("/me/signature")
async def save_my_signature(request: Request, signature: UploadFile = File(...)):
    caller = get_caller(request)
    if not caller.get("id"):
        raise HTTPException(status_code=400, detail="User record not found")
    if caller.get("user_type") == "client":
        raise HTTPException(status_code=403, detail="Clients cannot save signatures.")
    sig_path = save_signature_file(caller["name"], signature)
    requests.patch(
        f"{POSTGREST_URL}/users?id=eq.{caller['id']}",
        json={"signature_path": sig_path},
        timeout=10,
    ).raise_for_status()
    log_from_request(request, "Users", "Signature Saved", "user", caller["id"], caller["name"], sig_path, caller=caller)
    return {"signature_path": sig_path}


def _parse_id_list(raw: str) -> List[int]:
    txt = (raw or "").strip()
    if not txt:
        return []
    try:
        data = json.loads(txt)
        if isinstance(data, list):
            return [int(x) for x in data if str(x).isdigit()]
    except Exception:
        pass
    return [int(x.strip()) for x in txt.split(",") if x.strip().isdigit()]


def _sync_contractor_access(user_id: int, user_type: str, client_ids_raw: str, device_ids_raw: str, fallback_cid: Optional[int] = None) -> None:
    requests.delete(f"{POSTGREST_URL}/contractor_clients?user_id=eq.{user_id}", timeout=10).raise_for_status()
    requests.delete(f"{POSTGREST_URL}/contractor_devices?user_id=eq.{user_id}", timeout=10).raise_for_status()
    requests.delete(f"{POSTGREST_URL}/client_user_clients?user_id=eq.{user_id}", timeout=10).raise_for_status()
    if user_type == "client":
        cids = sorted(set(_parse_id_list(client_ids_raw) + ([fallback_cid] if fallback_cid else [])))
        if cids:
            requests.post(
                f"{POSTGREST_URL}/client_user_clients",
                json=[{"user_id": user_id, "location_customer_id": cid} for cid in cids],
                timeout=10,
            ).raise_for_status()
        return
    if user_type != "contractor":
        return
    cids = sorted(set(_parse_id_list(client_ids_raw)))
    dids = sorted(set(_parse_id_list(device_ids_raw)))
    if cids:
        requests.post(
            f"{POSTGREST_URL}/contractor_clients",
            json=[{"user_id": user_id, "location_customer_id": cid} for cid in cids],
            timeout=10,
        ).raise_for_status()
    if dids:
        requests.post(
            f"{POSTGREST_URL}/contractor_devices",
            json=[{"user_id": user_id, "device_id": did} for did in dids],
            timeout=10,
        ).raise_for_status()


@app.get("/users")
def list_users(request: Request):
    caller = get_caller(request)
    if caller.get("user_type") not in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="Forbidden")
    cols = "id,name,email,phone_number,user_type,enabled,signature_path,can_use_stamp,stamp_path,client_location_id,locations_customers!users_client_location_id_fkey(id,name),contractor_clients(location_customer_id),contractor_devices(device_id),client_user_clients(location_customer_id),created_at"
    if caller.get("user_type") == "super_admin":
        cols += ",password_plain"
    r = requests.get(
        f"{POSTGREST_URL}/users?select={cols}&order=id.asc",
        timeout=10,
    )
    r.raise_for_status()
    rows = r.json()
    for u in rows:
        contractor_cids = [x["location_customer_id"] for x in (u.pop("contractor_clients", None) or [])]
        client_cids = [x["location_customer_id"] for x in (u.pop("client_user_clients", None) or [])]
        if u.get("user_type") == "client":
            if u.get("client_location_id") and u["client_location_id"] not in client_cids:
                client_cids.insert(0, u["client_location_id"])
            u["allowed_client_ids"] = client_cids
        else:
            u["allowed_client_ids"] = contractor_cids
        u["allowed_device_ids"] = [x["device_id"] for x in (u.pop("contractor_devices", None) or [])]
    return rows


@app.post("/users")
async def create_user(
    request: Request,
    name: str = Form(...),
    email: str = Form(""),
    phone_number: str = Form(""),
    password: str = Form(...),
    user_type: str = Form("user"),
    enabled: bool = Form(True),
    can_use_stamp: bool = Form(True),
    stamp_path: str = Form(DEFAULT_STAMP),
    client_location_id: str = Form(""),
    allowed_client_ids: str = Form(""),
    allowed_device_ids: str = Form(""),
    signature: Optional[UploadFile] = File(None),
):
    caller = get_caller(request)
    caller_role = caller.get("user_type")
    if caller_role not in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="Forbidden")
    if caller_role == "admin" and user_type == "super_admin":
        raise HTTPException(status_code=403, detail="Admin cannot create Super Admin users.")
    clean_name = name.strip()
    clean_email = email.strip()
    if not clean_name or ":" in clean_name:
        raise HTTPException(status_code=400, detail="Invalid username (cannot be empty or contain ':').")
    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=400, detail="A valid email is required.")
    if not password:
        raise HTTPException(status_code=400, detail="Password is required.")
    if user_type not in VALID_USER_TYPES:
        raise HTTPException(status_code=400, detail="Invalid user type.")
    cid_list = sorted(set(_parse_id_list(allowed_client_ids))) if user_type == "client" else []
    cid = cid_list[0] if cid_list else (int(client_location_id) if client_location_id.strip().isdigit() else None)
    if user_type == "client" and not cid:
        raise HTTPException(status_code=400, detail="A client user must be linked to at least one Client.")
    no_stamp_role = user_type in ("client", "contractor")
    chosen_stamp = None if no_stamp_role else (stamp_path if stamp_path in VALID_STAMPS else DEFAULT_STAMP)
    effective_can_use_stamp = False if no_stamp_role else can_use_stamp

    sig_path = None
    if user_type != "client" and signature and signature.filename:
        sig_path = save_signature_file(clean_name, signature)

    payload = {
        "name": clean_name,
        "email": clean_email or None,
        "phone_number": phone_number.strip() or None,
        "password_hash": hash_password(password),
        "password_plain": password,
        "user_type": user_type,
        "enabled": enabled,
        "can_use_stamp": effective_can_use_stamp,
        "stamp_path": chosen_stamp,
        "client_location_id": cid if user_type == "client" else None,
        "signature_path": sig_path,
    }
    r = requests.post(
        f"{POSTGREST_URL}/users",
        headers={"Prefer": "return=representation"},
        json=payload,
        timeout=10,
    )
    if not r.ok:
        raise HTTPException(status_code=r.status_code, detail=r.text)
    created = r.json()[0]
    _sync_contractor_access(created["id"], user_type, allowed_client_ids, allowed_device_ids, cid if user_type == "client" else None)
    sync_htpasswd()
    log_from_request(request, "Users", "User Created", "user", created["id"], created["name"], f"Role: {user_type}, Email: {clean_email}", caller=caller)
    created.pop("password_hash", None)
    if caller_role != "super_admin":
        created.pop("password_plain", None)
    created["allowed_client_ids"] = sorted(set(cid_list + ([cid] if cid else []))) if user_type == "client" else (_parse_id_list(allowed_client_ids) if user_type == "contractor" else [])
    created["allowed_device_ids"] = _parse_id_list(allowed_device_ids) if user_type == "contractor" else []
    return created


@app.patch("/users/{user_id}")
async def update_user(
    user_id: int,
    request: Request,
    name: str = Form(""),
    email: str = Form(""),
    phone_number: str = Form(""),
    password: str = Form(""),
    user_type: str = Form("user"),
    enabled: bool = Form(True),
    can_use_stamp: bool = Form(True),
    stamp_path: str = Form(DEFAULT_STAMP),
    client_location_id: str = Form(""),
    allowed_client_ids: str = Form(""),
    allowed_device_ids: str = Form(""),
    signature: Optional[UploadFile] = File(None),
):
    caller = get_caller(request)
    caller_role = caller.get("user_type")
    if caller_role not in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="Forbidden")

    target_r = requests.get(f"{POSTGREST_URL}/users?id=eq.{user_id}&select=id,user_type", timeout=10)
    target_r.raise_for_status()
    targets = target_r.json()
    if not targets:
        raise HTTPException(status_code=404, detail="User not found")
    target = targets[0]

    if caller_role == "admin":
        if target.get("user_type") == "super_admin":
            raise HTTPException(status_code=403, detail="Admin cannot edit Super Admin users.")
        if user_type == "super_admin":
            raise HTTPException(status_code=403, detail="Admin cannot promote a user to Super Admin.")

    clean_name = name.strip()
    clean_email = email.strip()
    if not clean_name or ":" in clean_name:
        raise HTTPException(status_code=400, detail="Invalid username.")
    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=400, detail="A valid email is required.")
    if user_type not in VALID_USER_TYPES:
        raise HTTPException(status_code=400, detail="Invalid user type.")
    cid_list = sorted(set(_parse_id_list(allowed_client_ids))) if user_type == "client" else []
    cid = cid_list[0] if cid_list else (int(client_location_id) if client_location_id.strip().isdigit() else None)
    if user_type == "client" and not cid:
        raise HTTPException(status_code=400, detail="A client user must be linked to at least one Client.")
    no_stamp_role = user_type in ("client", "contractor")
    chosen_stamp = None if no_stamp_role else (stamp_path if stamp_path in VALID_STAMPS else DEFAULT_STAMP)
    effective_can_use_stamp = False if no_stamp_role else can_use_stamp

    payload = {
        "name": clean_name,
        "email": clean_email,
        "phone_number": phone_number.strip() or None,
        "user_type": user_type,
        "enabled": enabled,
        "can_use_stamp": effective_can_use_stamp,
        "stamp_path": chosen_stamp,
        "client_location_id": cid if user_type == "client" else None,
    }
    if user_type == "client":
        payload["signature_path"] = None
    if password:
        payload["password_hash"] = hash_password(password)
        payload["password_plain"] = password
    if user_type != "client" and signature and signature.filename:
        payload["signature_path"] = save_signature_file(clean_name, signature)

    r = requests.patch(
        f"{POSTGREST_URL}/users?id=eq.{user_id}",
        headers={"Prefer": "return=representation"},
        json=payload,
        timeout=10,
    )
    if not r.ok:
        raise HTTPException(status_code=r.status_code, detail=r.text)
    _sync_contractor_access(user_id, user_type, allowed_client_ids, allowed_device_ids, cid if user_type == "client" else None)
    sync_htpasswd()
    updated = r.json()[0]
    log_from_request(request, "Users", "User Updated", "user", user_id, clean_name, f"Role: {user_type}, Enabled: {enabled}", caller=caller)
    updated.pop("password_hash", None)
    if caller_role != "super_admin":
        updated.pop("password_plain", None)
    updated["allowed_client_ids"] = sorted(set(cid_list + ([cid] if cid else []))) if user_type == "client" else (_parse_id_list(allowed_client_ids) if user_type == "contractor" else [])
    updated["allowed_device_ids"] = _parse_id_list(allowed_device_ids) if user_type == "contractor" else []
    return updated


@app.post("/tsr/{tsr_id}/approve")
async def approve_tsr(tsr_id: int, request: Request):
    caller = get_caller(request)
    if caller.get("user_type") not in ("super_admin", "admin", "user"):
        raise HTTPException(status_code=403, detail="Only Super Admin, Admin, or User can approve TSRs.")

    body = await request.json() if (request.headers.get("content-type") or "").startswith("application/json") else {}
    req_stamp = body.get("stamp_path")
    if caller.get("can_use_stamp") is False:
        chosen_stamp = None
    elif req_stamp in VALID_STAMPS:
        chosen_stamp = req_stamp
    else:
        chosen_stamp = None

    patch_payload = {
        "approval_status": "approved",
        "approved_by_user_id": caller.get("id"),
        "approved_at": datetime.utcnow().isoformat() + "Z",
        "approved_stamp_path": chosen_stamp,
    }
    r = requests.patch(
        f"{POSTGREST_URL}/technical_service_reports?id=eq.{tsr_id}",
        headers={"Prefer": "return=representation"},
        json=patch_payload,
        timeout=10,
    )
    r.raise_for_status()
    rows = r.json()
    if not rows:
        raise HTTPException(status_code=404, detail="TSR not found")
    start_pdf_thread(tsr_id)
    log_from_request(request, "TSR", "TSR Approved", "tsr", tsr_id, rows[0].get("report_no"), f"Stamp: {chosen_stamp or 'None'}", caller=caller)
    return rows[0]


@app.get("/users/{user_id}/signature")
def get_user_signature(user_id: int):
    r = requests.get(f"{POSTGREST_URL}/users?id=eq.{user_id}&select=signature_path", timeout=10)
    r.raise_for_status()
    rows = r.json()
    if not rows or not rows[0].get("signature_path"):
        raise HTTPException(status_code=404, detail="Signature not found")
    p = ASSETS_DIR / rows[0]["signature_path"]
    if not p.exists():
        raise HTTPException(status_code=404, detail="Signature file missing")
    return FileResponse(p, media_type="image/png", headers={"Cache-Control": "no-store"})


def _save_entity_images(
    request: Request,
    entity_id: int,
    base_dir: Path,
    folder_name: str,
    rel_prefix: str,
    db_table: str,
    fk_col: str,
    files: List[UploadFile],
):
    caller = get_caller(request)
    if caller.get("user_type") == "client":
        raise HTTPException(status_code=403, detail="Clients cannot upload images.")

    target_dir = base_dir / folder_name
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(target_dir, 0o755)
    saved = []

    for f in files:
        orig_name = sanitize_name(Path(f.filename or "photo.jpg").name, 100)
        if not orig_name:
            orig_name = "photo.jpg"
        dest = target_dir / orig_name
        if dest.exists():
            stem, suf = dest.stem, dest.suffix
            dest = target_dir / f"{stem}_{int(time.time() * 1000)}{suf}"
        with dest.open("wb") as out:
            shutil.copyfileobj(f.file, out)
        os.chmod(dest, 0o644)

        rel_path = f"{rel_prefix}/{folder_name}/{dest.name}"
        ins = requests.post(
            f"{POSTGREST_URL}/{db_table}",
            headers={"Prefer": "return=representation"},
            json={fk_col: entity_id, "file_name": dest.name, "file_path": rel_path},
            timeout=10,
        )
        ins.raise_for_status()
        saved.extend(ins.json())

    if saved:
        cat = "Devices" if db_table == "device_images" else "Spare Items" if db_table == "spare_part_images" else "Brands & Models"
        log_from_request(request, cat, "Images Uploaded", db_table, entity_id, folder_name, f"{len(saved)} image(s)", caller=caller)
    return {"uploaded": len(saved), "images": saved}


def _delete_entity_image(
    request: Request,
    entity_id: int,
    img_id: int,
    db_table: str,
    fk_col: str,
):
    caller = get_caller(request)
    if caller.get("user_type") == "client":
        raise HTTPException(status_code=403, detail="Clients cannot delete images.")

    r = requests.get(
        f"{POSTGREST_URL}/{db_table}?id=eq.{img_id}&{fk_col}=eq.{entity_id}&select=id,file_name,file_path",
        timeout=10,
    )
    r.raise_for_status()
    rows = r.json()
    if rows:
        p = ASSETS_DIR / rows[0]["file_path"]
        if p.exists():
            p.unlink()
        requests.delete(f"{POSTGREST_URL}/{db_table}?id=eq.{img_id}", timeout=10).raise_for_status()
        cat = "Devices" if db_table == "device_images" else "Spare Items" if db_table == "spare_part_images" else "Brands & Models"
        log_from_request(request, cat, "Image Deleted", db_table, entity_id, f"#{entity_id}", rows[0].get("file_name"), caller=caller)
    return {"deleted": img_id}


@app.post("/devices/{device_id}/images")
async def upload_device_images(device_id: int, request: Request, files: List[UploadFile] = File(...)):
    return _save_entity_images(
        request, device_id, DEVICES_IMAGES_DIR, f"device_{device_id}", "devices", "device_images", "device_id", files
    )


@app.delete("/devices/{device_id}/images/{img_id}")
def delete_device_image(device_id: int, img_id: int, request: Request):
    return _delete_entity_image(request, device_id, img_id, "device_images", "device_id")


@app.post("/spare-parts/{spare_id}/images")
async def upload_spare_images(spare_id: int, request: Request, files: List[UploadFile] = File(...)):
    return _save_entity_images(
        request, spare_id, SPARE_IMAGES_DIR, f"spare_{spare_id}", "spareParts", "spare_part_images", "spare_part_id", files
    )


@app.delete("/spare-parts/{spare_id}/images/{img_id}")
def delete_spare_image(spare_id: int, img_id: int, request: Request):
    return _delete_entity_image(request, spare_id, img_id, "spare_part_images", "spare_part_id")


@app.post("/models/{model_id}/images")
async def upload_model_images(model_id: int, request: Request, files: List[UploadFile] = File(...)):
    caller = get_caller(request)
    if caller.get("user_type") not in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="Only Super Admin or Admin can manage model images.")
    return _save_entity_images(
        request, model_id, MODEL_IMAGES_DIR, f"model_{model_id}", "models", "model_images", "product_model_id", files
    )


@app.delete("/models/{model_id}/images/{img_id}")
def delete_model_image(model_id: int, img_id: int, request: Request):
    caller = get_caller(request)
    if caller.get("user_type") not in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="Only Super Admin or Admin can manage model images.")
    return _delete_entity_image(request, model_id, img_id, "model_images", "product_model_id")


@app.post("/models/{model_id}/remove")
async def remove_product_model(model_id: int, request: Request):
    caller = get_caller(request)
    if caller.get("user_type") not in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="Only Super Admin or Admin can remove models.")

    body = await request.json() if (request.headers.get("content-type") or "").startswith("application/json") else {}
    action = (body.get("action") or "unlink").strip().lower()
    target_model_id = body.get("target_model_id")

    if action not in ("reassign", "unlink"):
        raise HTTPException(status_code=400, detail="Invalid action; use 'reassign' or 'unlink'.")
    if action == "reassign":
        if not target_model_id or int(target_model_id) == model_id:
            raise HTTPException(status_code=400, detail="Please select a different target model.")
        target_model_id = int(target_model_id)
        chk = requests.get(f"{POSTGREST_URL}/product_models?id=eq.{target_model_id}&select=id", timeout=10)
        chk.raise_for_status()
        if not chk.json():
            raise HTTPException(status_code=404, detail="Target model not found.")
    else:
        target_model_id = None

    # Update all devices and spare parts referencing this model
    requests.patch(
        f"{POSTGREST_URL}/traceability_logs?product_model_id=eq.{model_id}",
        json={"product_model_id": target_model_id},
        timeout=15,
    ).raise_for_status()
    requests.patch(
        f"{POSTGREST_URL}/spare_parts?product_model_id=eq.{model_id}",
        json={"product_model_id": target_model_id},
        timeout=15,
    ).raise_for_status()

    # Clean up model images folder on disk if present
    model_dir = MODEL_IMAGES_DIR / f"model_{model_id}"
    if model_dir.exists():
        shutil.rmtree(model_dir, ignore_errors=True)

    # Delete the model (cascades model_images rows)
    dr = requests.delete(f"{POSTGREST_URL}/product_models?id=eq.{model_id}", timeout=10)
    dr.raise_for_status()
    log_from_request(request, "Brands & Models", "Model Removed", "model", model_id, f"Model #{model_id}", f"Action: {action}, Target: {target_model_id}", caller=caller)
    return {"deleted": model_id, "action": action, "target_model_id": target_model_id}


@app.post("/brands/{brand_id}/logo")
async def upload_brand_logo(brand_id: int, request: Request, file: UploadFile = File(...)):
    caller = get_caller(request)
    if caller.get("user_type") not in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="Only Super Admin or Admin can manage brand logos.")

    br = requests.get(f"{POSTGREST_URL}/brands?id=eq.{brand_id}&select=id,name,logo_path", timeout=10)
    br.raise_for_status()
    rows = br.json()
    if not rows:
        raise HTTPException(status_code=404, detail="Brand not found")
    brand = rows[0]

    ext = Path(file.filename or "logo.png").suffix.lower()
    if ext not in (".png", ".jpg", ".jpeg", ".webp", ".svg"):
        ext = ".png"

    BRANDS_DIR.mkdir(parents=True, exist_ok=True)
    safe = sanitize_name(brand["name"], 40).replace(" ", "_").lower() or f"brand_{brand_id}"
    dest = BRANDS_DIR / f"brand_{brand_id}_{safe}{ext}"

    # Clean up previous logo file if different filename
    old_rel = brand.get("logo_path")
    if old_rel:
        old_p = ASSETS_DIR / old_rel
        if old_p.exists() and old_p != dest:
            try:
                old_p.unlink()
            except OSError:
                pass

    with dest.open("wb") as out:
        shutil.copyfileobj(file.file, out)
    os.chmod(dest, 0o644)

    rel_path = f"brands/{dest.name}"
    pr = requests.patch(
        f"{POSTGREST_URL}/brands?id=eq.{brand_id}",
        headers={"Prefer": "return=representation"},
        json={"logo_path": rel_path},
        timeout=10,
    )
    pr.raise_for_status()
    log_from_request(request, "Brands & Models", "Brand Logo Uploaded", "brand", brand_id, brand["name"], rel_path, caller=caller)
    return pr.json()[0]


@app.delete("/brands/{brand_id}/logo")
def delete_brand_logo(brand_id: int, request: Request):
    caller = get_caller(request)
    if caller.get("user_type") not in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="Only Super Admin or Admin can manage brand logos.")

    br = requests.get(f"{POSTGREST_URL}/brands?id=eq.{brand_id}&select=id,logo_path", timeout=10)
    br.raise_for_status()
    rows = br.json()
    if rows and rows[0].get("logo_path"):
        p = ASSETS_DIR / rows[0]["logo_path"]
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass
    pr = requests.patch(
        f"{POSTGREST_URL}/brands?id=eq.{brand_id}",
        headers={"Prefer": "return=representation"},
        json={"logo_path": None},
        timeout=10,
    )
    pr.raise_for_status()
    log_from_request(request, "Brands & Models", "Brand Logo Removed", "brand", brand_id, f"Brand #{brand_id}", None, caller=caller)
    return pr.json()[0]


async def _upload_entity_pdfs(
    table: str,
    fk_col: str,
    owner_table: str,
    owner_name_col: str,
    base_dir: Path,
    rel_prefix: str,
    entity_type: str,
    action_label: str,
    owner_id: int,
    request: Request,
    files: List[UploadFile],
):
    caller = get_caller(request)
    if caller.get("user_type") not in ("super_admin", "admin", "user"):
        raise HTTPException(status_code=403, detail="Only staff users can upload PDFs.")

    ow = requests.get(f"{POSTGREST_URL}/{owner_table}?id=eq.{owner_id}&select=id,{owner_name_col}", timeout=10)
    ow.raise_for_status()
    rows = ow.json()
    if not rows:
        raise HTTPException(status_code=404, detail=f"{entity_type.capitalize()} not found")
    owner_name = rows[0].get(owner_name_col) or f"{entity_type} #{owner_id}"

    target_dir = base_dir / str(owner_id)
    target_dir.mkdir(parents=True, exist_ok=True)
    saved = []
    for f in files:
        orig_name = Path(f.filename or "document.pdf").name
        if Path(orig_name).suffix.lower() != ".pdf":
            raise HTTPException(status_code=400, detail=f"Only PDF files are allowed (got {orig_name}).")
        raw = await f.read()
        if not raw:
            continue
        safe_stem = "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in Path(orig_name).stem).strip("._") or "document"
        dest_name = f"{safe_stem}.pdf"
        dest = target_dir / dest_name
        if dest.exists():
            dest_name = f"{safe_stem}_{int(datetime.now().timestamp())}.pdf"
            dest = target_dir / dest_name
        dest.write_bytes(raw)
        rel_path = f"{rel_prefix}/{owner_id}/{dest_name}"
        ins = requests.post(
            f"{POSTGREST_URL}/{table}",
            headers={"Prefer": "return=representation"},
            json={
                fk_col: owner_id,
                "file_name": orig_name,
                "file_path": rel_path,
                "uploaded_by": caller.get("name") or "unknown",
            },
            timeout=10,
        )
        ins.raise_for_status()
        saved.extend(ins.json())

    if saved:
        names = ", ".join(s.get("file_name", "") for s in saved)
        log_from_request(request, "Brands & Models", action_label, entity_type, owner_id, owner_name, names, caller=caller)
    return {"saved": saved}


def _get_entity_pdf(table: str, fk_col: str, owner_id: int, doc_id: int, download: bool = False):
    r = requests.get(f"{POSTGREST_URL}/{table}?id=eq.{doc_id}&{fk_col}=eq.{owner_id}&limit=1", timeout=10)
    r.raise_for_status()
    rows = r.json()
    if not rows:
        raise HTTPException(status_code=404, detail="Document not found")
    doc = rows[0]
    p = ASSETS_DIR / doc["file_path"]
    if not p.exists():
        raise HTTPException(status_code=404, detail="File missing on disk")
    disp = "attachment" if download else "inline"
    return FileResponse(p, media_type="application/pdf", headers={"Content-Disposition": f'{disp}; filename="{doc["file_name"]}"'})


def _delete_entity_pdf(table: str, fk_col: str, entity_type: str, action_label: str, owner_id: int, doc_id: int, request: Request):
    caller = get_caller(request)
    if caller.get("user_type") not in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="Only Super Admin or Admin can delete PDFs.")

    r = requests.get(f"{POSTGREST_URL}/{table}?id=eq.{doc_id}&{fk_col}=eq.{owner_id}&limit=1", timeout=10)
    r.raise_for_status()
    rows = r.json()
    if not rows:
        raise HTTPException(status_code=404, detail="Document not found")
    doc = rows[0]
    p = ASSETS_DIR / doc["file_path"]
    if p.exists():
        try:
            p.unlink()
        except OSError:
            pass
    dr = requests.delete(f"{POSTGREST_URL}/{table}?id=eq.{doc_id}", timeout=10)
    dr.raise_for_status()
    log_from_request(request, "Brands & Models", action_label, entity_type, owner_id, doc.get("file_name") or f"Doc #{doc_id}", doc.get("file_path"), caller=caller)
    return {"ok": True}


@app.post("/brands/{brand_id}/documents")
async def upload_brand_documents(brand_id: int, request: Request, files: List[UploadFile] = File(...)):
    return await _upload_entity_pdfs("brand_documents", "brand_id", "brands", "name", BRAND_DOCS_DIR, "brandDocs", "brand", "Brand PDF Uploaded", brand_id, request, files)


@app.get("/brands/{brand_id}/documents/{doc_id}")
def get_brand_document(brand_id: int, doc_id: int, download: bool = False):
    return _get_entity_pdf("brand_documents", "brand_id", brand_id, doc_id, download)


@app.delete("/brands/{brand_id}/documents/{doc_id}")
def delete_brand_document(brand_id: int, doc_id: int, request: Request):
    return _delete_entity_pdf("brand_documents", "brand_id", "brand", "Brand PDF Deleted", brand_id, doc_id, request)


@app.post("/models/{model_id}/documents")
async def upload_model_documents(model_id: int, request: Request, files: List[UploadFile] = File(...)):
    return await _upload_entity_pdfs("model_documents", "model_id", "product_models", "model_name", MODEL_DOCS_DIR, "modelDocs", "model", "Model PDF Uploaded", model_id, request, files)


@app.get("/models/{model_id}/documents/{doc_id}")
def get_model_document(model_id: int, doc_id: int, download: bool = False):
    return _get_entity_pdf("model_documents", "model_id", model_id, doc_id, download)


@app.delete("/models/{model_id}/documents/{doc_id}")
def delete_model_document(model_id: int, doc_id: int, request: Request):
    return _delete_entity_pdf("model_documents", "model_id", "model", "Model PDF Deleted", model_id, doc_id, request)


@app.post("/import-csv")
async def import_unified_csv(request: Request, file: UploadFile = File(...)):
    caller = get_caller(request)
    if caller.get("user_type") != "super_admin":
        raise HTTPException(status_code=403, detail="Only Super Admin can import CSV data.")

    raw = (await file.read()).decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(raw))
    if not reader.fieldnames:
        raise HTTPException(status_code=400, detail="CSV file is empty or missing headers.")

    DATE_FMTS = [
        "%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y",
        "%d-%b-%Y", "%d-%b-%y", "%d %b %Y", "%d %b %y",
        "%d-%m-%Y", "%d.%m.%Y",
    ]

    def parse_dt(val: str | None):
        s = (val or "").strip()
        if not s or s.lower() in ("n/a", "null", "none", "—", "-"):
            return None
        s = re.sub(r"\bSept\b", "Sep", s, flags=re.IGNORECASE)
        for fmt in DATE_FMTS:
            try:
                return datetime.strptime(s, fmt).date().isoformat()
            except ValueError:
                pass
        return None

    def parse_bool(val: str | None) -> bool:
        return (val or "").strip().lower() in ("true", "1", "yes", "md")

    def parse_num(val: str | None):
        s = (val or "").strip()
        if not s:
            return None
        try:
            f = float(s)
            return int(f) if f.is_integer() else f
        except ValueError:
            return None

    # Preload reference caches
    brands_map = {
        b["name"].lower(): b["id"]
        for b in requests.get(f"{POSTGREST_URL}/brands?select=id,name", timeout=10).json()
    }
    models_map = {
        (m["brand_id"], m["model_name"].lower(), (m.get("item_code") or "").lower()): m["id"]
        for m in requests.get(f"{POSTGREST_URL}/product_models?select=id,brand_id,model_name,item_code", timeout=10).json()
    }
    statuses_map = {
        s["name"].lower(): s["id"]
        for s in requests.get(f"{POSTGREST_URL}/statuses?select=id,name", timeout=10).json()
    }
    clients_map = {
        c["name"].lower(): c
        for c in requests.get(f"{POSTGREST_URL}/locations_customers?select=id,name,address", timeout=10).json()
    }
    existing_ids = {
        d["id"]
        for d in requests.get(f"{POSTGREST_URL}/traceability_logs?select=id", timeout=10).json()
    }

    updated = 0
    inserted = 0
    synced_clients = set()

    def parse_contacts_str(text: str | None, ctype: str):
        out = []
        for part in (text or "").split(";"):
            part = part.strip()
            if not part:
                continue
            pieces = [p.strip() for p in part.split("|")]
            cname = pieces[0] if len(pieces) > 0 else ""
            phone = pieces[1] if len(pieces) > 1 else ""
            email = pieces[2] if len(pieces) > 2 else ""
            if cname:
                out.append({
                    "contact_type": ctype,
                    "contact_name": cname,
                    "phone": phone or None,
                    "email": email or None,
                })
        return out

    for row in reader:
        brand_name = (row.get("brand") or "").strip()
        model_name = (row.get("model") or "").strip()
        item_code = (row.get("item_code") or "").strip() or None
        client_name = (row.get("client_name") or row.get("location_customer") or "").strip()
        client_addr = (row.get("client_address") or "").strip() or None

        pm_id = None
        if brand_name:
            b_key = brand_name.lower()
            if b_key not in brands_map:
                br = requests.post(
                    f"{POSTGREST_URL}/brands",
                    headers={"Prefer": "return=representation"},
                    json={"name": brand_name},
                    timeout=10,
                )
                br.raise_for_status()
                brands_map[b_key] = br.json()[0]["id"]
            b_id = brands_map[b_key]
            if model_name:
                m_key = (b_id, model_name.lower(), (item_code or "").lower())
                if m_key not in models_map:
                    mr = requests.post(
                        f"{POSTGREST_URL}/product_models",
                        headers={"Prefer": "return=representation"},
                        json={"brand_id": b_id, "model_name": model_name, "item_code": item_code},
                        timeout=10,
                    )
                    mr.raise_for_status()
                    models_map[m_key] = mr.json()[0]["id"]
                pm_id = models_map[m_key]

        loc_id = None
        if client_name:
            c_key = client_name.lower()
            if c_key not in clients_map:
                cr = requests.post(
                    f"{POSTGREST_URL}/locations_customers",
                    headers={"Prefer": "return=representation"},
                    json={"name": client_name, "address": client_addr},
                    timeout=10,
                )
                cr.raise_for_status()
                clients_map[c_key] = cr.json()[0]
            else:
                if client_addr is not None and clients_map[c_key].get("address") != client_addr:
                    requests.patch(
                        f"{POSTGREST_URL}/locations_customers?id=eq.{clients_map[c_key]['id']}",
                        json={"address": client_addr},
                        timeout=10,
                    )
                    clients_map[c_key]["address"] = client_addr
            loc_id = clients_map[c_key]["id"]

            if loc_id not in synced_clients and (
                "client_biomed_contacts" in row or "client_procurement_contacts" in row
            ):
                synced_clients.add(loc_id)
                biomed = parse_contacts_str(row.get("client_biomed_contacts"), "biomed")
                proc = parse_contacts_str(row.get("client_procurement_contacts"), "procurement")
                if biomed or proc:
                    requests.delete(f"{POSTGREST_URL}/customer_contacts?location_customer_id=eq.{loc_id}", timeout=10)
                    for ct in biomed + proc:
                        ct["location_customer_id"] = loc_id
                        requests.post(f"{POSTGREST_URL}/customer_contacts", json=ct, timeout=10)

        dev_id_str = (row.get("device_id") or row.get("id") or "").strip()
        dev_id = int(dev_id_str) if dev_id_str.isdigit() else None
        has_device_data = bool(pm_id or (row.get("serial_number") or "").strip() or dev_id)
        if not has_device_data:
            continue

        st_name = (row.get("status") or "").strip().lower()
        status_id = statuses_map.get(st_name)

        dev_payload = {
            "is_md": parse_bool(row.get("is_md")),
            "product_model_id": pm_id,
            "status_id": status_id,
            "location_customer_id": loc_id,
            "serial_number": (row.get("serial_number") or "").strip() or None,
            "lot_batch_no": (row.get("lot_batch_no") or "").strip() or None,
            "qty": parse_num(row.get("qty")),
            "supplier_invoice_no": (row.get("supplier_invoice_no") or "").strip() or None,
            "po_number": (row.get("po_number") or "").strip() or None,
            "date_purchased": parse_dt(row.get("date_purchased")),
            "our_invoice_no": (row.get("our_invoice_no") or "").strip() or None,
            "our_do_no": (row.get("our_do_no") or "").strip() or None,
            "date_delivered": parse_dt(row.get("date_delivered") or row.get("date_sold")),
            "date_installed_tnc": parse_dt(row.get("date_installed_tnc")),
            "last_service_date": parse_dt(row.get("last_service_date")),
            "next_ppm_date": parse_dt(row.get("next_ppm_date")),
            "remarks": (row.get("remarks") or "").strip() or None,
        }

        if dev_id and dev_id in existing_ids:
            r = requests.patch(
                f"{POSTGREST_URL}/traceability_logs?id=eq.{dev_id}",
                json=dev_payload,
                timeout=10,
            )
            r.raise_for_status()
            updated += 1
        else:
            r = requests.post(
                f"{POSTGREST_URL}/traceability_logs",
                json=dev_payload,
                timeout=10,
            )
            r.raise_for_status()
            inserted += 1

    log_from_request(request, "Exports & Imports", "CSV Imported", "csv", None, file.filename, f"Updated: {updated}, Inserted: {inserted}, Clients synced: {len(synced_clients)}")
    return {"updated": updated, "inserted": inserted, "clients_synced": len(synced_clients)}


def _esc(val) -> str:
    return html_mod.escape("" if val is None else str(val))


def _st_badge(name: Optional[str]) -> str:
    if not name:
        return '<span class="muted">—</span>'
    cls = (
        "st-sold" if name in ("Sold", "Used in TSR")
        else "st-stock" if name == "Stock"
        else "st-loan" if name == "On Loan"
        else "st-demo"
    )
    return f'<span class="badge {cls}">{_esc(name)}</span>'


def wrap_report_html(title: str, pills: List[tuple], headers: List[str], tr_html: List[str]) -> str:
    wl = get_white_label_config()
    accent = wl["primary_color"]
    accent_dark = _darken_hex(accent, 0.76)
    brand_name = wl["brand_name"]
    logo_url = f"http://127.0.0.1:5000/assets/{wl['logo_filename']}"
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M")
    pills_html = "".join(f'<div class="pill">{_esc(k)}: <strong>{_esc(v)}</strong></div>' for k, v in pills)
    th_html = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    colspan = len(headers)
    body_rows = "".join(tr_html) if tr_html else f"<tr><td colspan='{colspan}' style='text-align:center; padding:18px; color:#64748b;'>No matching records found.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<style>
  @page {{
    size: A4 landscape;
    margin: 12mm 10mm 16mm 10mm;
    @bottom-left {{
      content: "{_esc(brand_name)} — {_esc(title)}";
      font-family: Arial, Helvetica, sans-serif;
      font-size: 8px;
      color: #64748b;
      vertical-align: top;
      padding-top: 2mm;
    }}
    @bottom-right {{
      content: "Page " counter(page) "/" counter(pages);
      font-family: Arial, Helvetica, sans-serif;
      font-size: 8px;
      font-weight: 600;
      color: #334155;
      vertical-align: top;
      padding-top: 2mm;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: Arial, Helvetica, sans-serif; color: #0f172a; margin: 0; font-size: 9.5px; }}
  .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid {accent}; padding-bottom: 8px; margin-bottom: 10px; }}
  .header-left {{ display: flex; align-items: center; gap: 12px; }}
  .header-left img {{ height: 34px; width: auto; }}
  h1 {{ margin: 0; font-size: 16px; color: #0f172a; }}
  .sub {{ color: #475569; font-size: 9.5px; margin-top: 2px; }}
  .summary {{ display: flex; gap: 8px; flex-wrap: wrap; }}
  .pill {{ background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 6px; padding: 4px 9px; font-size: 9.5px; }}
  .pill strong {{ color: {accent_dark}; }}
  table {{ width: 100%; border-collapse: collapse; }}
  thead {{ display: table-header-group; }}
  th {{ background: {accent}; color: #fff; text-align: left; padding: 6px 6px; font-size: 8.5px; text-transform: uppercase; letter-spacing: 0.03em; }}
  td {{ padding: 5px 6px; border-bottom: 1px solid #e2e8f0; vertical-align: top; word-break: break-word; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  tr {{ break-inside: avoid; }}
  .mono {{ font-family: "Courier New", monospace; font-size: 8.8px; }}
  .nowrap {{ white-space: nowrap; }}
  .muted {{ color: #64748b; }}
  .badge {{ display: inline-block; padding: 1px 6px; border-radius: 999px; font-size: 8px; font-weight: 700; white-space: nowrap; }}
  .md {{ background: #ccfbf1; color: #0f766e; }}
  .nonmd {{ background: #e2e8f0; color: #334155; }}
  .st-sold {{ background: #dcfce7; color: #166534; }}
  .st-stock {{ background: #dbeafe; color: #1e40af; }}
  .st-loan {{ background: #fef3c7; color: #92400e; }}
  .st-demo {{ background: #f3e8ff; color: #6b21a8; }}
  .st-danger {{ background: #fee2e2; color: #991b1b; }}
</style>
</head>
<body>
  <div class="header">
    <div class="header-left">
      <img src="{logo_url}" alt="{_esc(brand_name)}" />
      <div>
        <h1>{_esc(title)}</h1>
        <div class="sub">Generated on {_esc(generated_at)}</div>
      </div>
    </div>
    <div class="summary">{pills_html}</div>
  </div>
  <table>
    <thead><tr>{th_html}</tr></thead>
    <tbody>{body_rows}</tbody>
  </table>
</body>
</html>"""


def render_html_to_pdf(html_doc: str, filename: str) -> Response:
    with tempfile.NamedTemporaryFile(suffix=".html", delete=False, mode="w", encoding="utf-8") as htmp:
        htmp.write(html_doc)
        html_path = Path(htmp.name)
    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as ptmp:
        pdf_path = Path(ptmp.name)

    try:
        cmd = [
            "chromium",
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-pdf-header-footer",
            f"--print-to-pdf={pdf_path}",
            f"file://{html_path}",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if proc.returncode != 0 or not pdf_path.exists():
            raise HTTPException(
                status_code=500,
                detail=f"Chromium PDF failed: {proc.stderr or proc.stdout}",
            )
        pdf_bytes = pdf_path.read_bytes()
    finally:
        for p in (html_path, pdf_path):
            if p.exists():
                p.unlink()

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    stem = filename[:-4] if filename.lower().endswith(".pdf") else filename
    stamped_filename = f"{stem}_{ts}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{stamped_filename}"',
            "Cache-Control": "no-store",
        },
    )


def _fetch_devices_rows():
    select = (
        "id,is_md,serial_number,lot_batch_no,qty,po_number,date_purchased,date_delivered,next_ppm_date,"
        "shelf_number,location_customer_id,remarks,"
        "product_models(model_name,item_code,brands(name)),statuses(name),"
        "locations_customers(name),stock_locations(name)"
    )
    r = requests.get(
        f"{POSTGREST_URL}/traceability_logs?select={requests.utils.quote(select)}&order=id.asc",
        timeout=15,
    )
    r.raise_for_status()
    return r.json()


@app.get("/export/devices-pdf")
def export_devices_pdf(
    request: Request,
    scope: str = "all",
    status: str = "all",
    brand: str = "all",
    customer: str = "all",
    purchased_start: str = "",
    purchased_end: str = "",
    sort_col: str = "date_purchased",
    sort_dir: str = "desc",
    q: str = "",
    exclude_stock: bool = True,
):
    caller = get_caller(request)
    scope_norm = (scope or "all").strip().lower()
    if scope_norm not in ("md", "non_md", "all"):
        raise HTTPException(status_code=400, detail="Invalid scope; use md, non_md, or all")

    rows = _fetch_devices_rows()
    q_low = q.strip().lower()
    p_start = purchased_start.strip()
    p_end = purchased_end.strip()
    filtered = []
    caller_client_ids = {str(x) for x in (caller.get("allowed_client_ids") or [])}
    if not caller_client_ids and caller.get("client_location_id"):
        caller_client_ids.add(str(caller.get("client_location_id")))
    for row in rows:
        st_name = (row.get("statuses") or {}).get("name")
        if exclude_stock and st_name == "Stock":
            continue
        if caller.get("user_type") == "client" and str(row.get("location_customer_id")) not in caller_client_ids:
            continue
        if scope_norm == "md" and not row.get("is_md"):
            continue
        if scope_norm == "non_md" and row.get("is_md"):
            continue
        if status == "null" and st_name is not None:
            continue
        if status not in ("all", "null") and st_name != status:
            continue
        br_name = ((row.get("product_models") or {}).get("brands") or {}).get("name") or ""
        if brand != "all" and br_name != brand:
            continue
        cust_name = (row.get("locations_customers") or {}).get("name") or ""
        if customer != "all" and cust_name != customer:
            continue
        dp = row.get("date_purchased") or ""
        if p_start and (not dp or dp < p_start):
            continue
        if p_end and (not dp or dp > p_end):
            continue
        if q_low:
            pm = row.get("product_models") or {}
            hay = " ".join(filter(None, [
                row.get("serial_number"), row.get("lot_batch_no"), br_name,
                pm.get("model_name"), pm.get("item_code"), cust_name,
                row.get("po_number"), row.get("remarks"), st_name
            ])).lower()
            if q_low not in hay:
                continue
        filtered.append(row)

    def _sort_key(row):
        pm = row.get("product_models") or {}
        if sort_col == "brand":
            val = f"{(pm.get('brands') or {}).get('name') or ''} {pm.get('model_name') or ''}".lower().strip()
        elif sort_col == "customer":
            val = ((row.get("locations_customers") or {}).get("name") or "").lower().strip()
        elif sort_col == "date_delivered":
            val = row.get("date_delivered") or ""
        else:
            val = row.get("date_purchased") or ""
        return val

    non_empty = [r for r in filtered if _sort_key(r) != ""]
    empty = [r for r in filtered if _sort_key(r) == ""]
    non_empty.sort(key=_sort_key, reverse=(sort_dir.lower() == "desc"))
    filtered = non_empty + empty

    title_map = {"md": "MD Devices Report", "non_md": "Non-MD Devices Report", "all": "Devices Report (MD & Non-MD)"}
    file_map = {"md": "chyromed_md_devices.pdf", "non_md": "chyromed_non_md_devices.pdf", "all": "chyromed_devices_report.pdf"}

    md_count = sum(1 for x in filtered if x.get("is_md"))
    sold_count = sum(1 for x in filtered if (x.get("statuses") or {}).get("name") == "Sold")
    tr_html = []
    for idx, row in enumerate(filtered, 1):
        pm = row.get("product_models") or {}
        br = (pm.get("brands") or {}).get("name") or "—"
        md = pm.get("model_name") or "—"
        code = pm.get("item_code") or "—"
        st = (row.get("statuses") or {}).get("name")
        cust = (row.get("locations_customers") or {}).get("name") or "—"
        md_badge = '<span class="badge md">MD</span>' if row.get("is_md") else '<span class="badge nonmd">Non-MD</span>'
        tr_html.append(
            f"<tr>"
            f"<td class='mono'>{idx}</td><td>{md_badge}</td>"
            f"<td><strong>{_esc(br)}</strong><br><span class='muted'>{_esc(md)}</span></td>"
            f"<td class='mono'>{_esc(code)}</td>"
            f"<td class='mono'>{_esc(row.get('serial_number') or '—')}</td>"
            f"<td class='mono'>{_esc(row.get('lot_batch_no') or '—')}</td>"
            f"<td>{_st_badge(st)}</td><td>{_esc(cust)}</td>"
            f"<td class='mono'>{_esc(row.get('po_number') or '—')}</td>"
            f"<td class='mono nowrap'>{_esc(row.get('date_purchased') or '—')}</td>"
            f"<td class='mono nowrap'>{_esc(row.get('date_delivered') or '—')}</td>"
            f"<td class='mono nowrap'>{_esc(row.get('next_ppm_date') or '—')}</td>"
            f"</tr>"
        )

    html_doc = wrap_report_html(
        title_map[scope_norm],
        [("Total", len(filtered)), ("MD", md_count), ("Non-MD", len(filtered) - md_count), ("Sold", sold_count)],
        ["#", "Type", "Brand / Model", "Item Code", "S/N", "Lot No.", "Status", "Customer", "PO No.", "Purchased", "Delivered", "Next PPM"],
        tr_html,
    )
    log_from_request(request, "Exports & Imports", "Exported Devices PDF", "pdf", None, title_map[scope_norm], f"Rows: {len(filtered)}, Scope: {scope_norm}", caller=caller)
    return render_html_to_pdf(html_doc, file_map[scope_norm])


@app.get("/export/inventory-pdf")
def export_inventory_pdf(
    request: Request,
    md: str = "all",
    brand: str = "all",
    stock_location: str = "all",
    q: str = "",
):
    caller = get_caller(request)
    if caller.get("user_type") == "client":
        raise HTTPException(status_code=403, detail="Forbidden")

    rows = [r for r in _fetch_devices_rows() if (r.get("statuses") or {}).get("name") == "Stock"]
    q_low = q.strip().lower()
    filtered = []
    for row in rows:
        if md != "all" and str(bool(row.get("is_md"))).lower() != md.lower():
            continue
        br_name = ((row.get("product_models") or {}).get("brands") or {}).get("name") or ""
        if brand != "all" and br_name != brand:
            continue
        sl_name = (row.get("stock_locations") or {}).get("name") or ""
        if stock_location != "all" and sl_name != stock_location:
            continue
        if q_low:
            pm = row.get("product_models") or {}
            hay = " ".join(filter(None, [
                row.get("serial_number"), row.get("lot_batch_no"), br_name,
                pm.get("model_name"), pm.get("item_code"), row.get("po_number"),
                row.get("remarks"), sl_name, row.get("shelf_number")
            ])).lower()
            if q_low not in hay:
                continue
        filtered.append(row)

    md_count = sum(1 for x in filtered if x.get("is_md"))
    tr_html = []
    for idx, row in enumerate(filtered, 1):
        pm = row.get("product_models") or {}
        br = (pm.get("brands") or {}).get("name") or "—"
        model_name = pm.get("model_name") or "—"
        sl_name = (row.get("stock_locations") or {}).get("name") or "—"
        md_badge = '<span class="badge md">MD</span>' if row.get("is_md") else '<span class="badge nonmd">Non-MD</span>'
        tr_html.append(
            f"<tr>"
            f"<td class='mono'>{idx}</td><td>{md_badge}</td>"
            f"<td><strong>{_esc(br)}</strong><br><span class='muted'>{_esc(model_name)}</span></td>"
            f"<td class='mono'>{_esc(pm.get('item_code') or '—')}</td>"
            f"<td class='mono'>{_esc(row.get('serial_number') or '—')}</td>"
            f"<td class='mono'>{_esc(row.get('lot_batch_no') or '—')}</td>"
            f"<td class='mono'>{_esc(row.get('qty') if row.get('qty') is not None else '—')}</td>"
            f"<td>{_esc(sl_name)}</td>"
            f"<td class='mono'>{_esc(row.get('shelf_number') or '—')}</td>"
            f"<td class='mono'>{_esc(row.get('po_number') or '—')}</td>"
            f"<td class='mono nowrap'>{_esc(row.get('date_purchased') or '—')}</td>"
            f"</tr>"
        )

    html_doc = wrap_report_html(
        "Inventory (Stock) Report",
        [("Total Stock", len(filtered)), ("MD", md_count), ("Non-MD", len(filtered) - md_count)],
        ["#", "Type", "Brand / Model", "Item Code", "S/N", "Lot No.", "Qty", "Stock Location", "Shelf", "PO No.", "Purchased"],
        tr_html,
    )
    log_from_request(request, "Exports & Imports", "Exported Inventory PDF", "pdf", None, "Inventory Report", f"Rows: {len(filtered)}", caller=caller)
    return render_html_to_pdf(html_doc, "chyromed_inventory_report.pdf")


@app.get("/export/spare-pdf")
def export_spare_pdf(
    request: Request,
    mode: str = "inv",
    part_type: str = "all",
    stock_location: str = "all",
    low: str = "all",
    action_type: str = "all",
    q: str = "",
):
    caller = get_caller(request)
    if caller.get("user_type") == "client":
        raise HTTPException(status_code=403, detail="Forbidden")

    q_low = q.strip().lower()
    if mode == "used":
        select = "*,spare_parts(id,name,part_number,part_type),technical_service_reports(id,report_no),locations_customers(id,name),users(id,name)"
        r = requests.get(
            f"{POSTGREST_URL}/spare_part_transactions?select={requests.utils.quote(select)}&order=id.desc",
            timeout=15,
        )
        r.raise_for_status()
        txs = r.json()
        filtered = []
        for t in txs:
            if action_type != "all" and t.get("action_type") != action_type:
                continue
            sp = t.get("spare_parts") or {}
            if q_low:
                hay = " ".join(filter(None, [
                    sp.get("name"), sp.get("part_number"), t.get("action_type"),
                    (t.get("technical_service_reports") or {}).get("report_no"),
                    (t.get("locations_customers") or {}).get("name"),
                    t.get("invoice_no"), t.get("notes"), (t.get("users") or {}).get("name")
                ])).lower()
                if q_low not in hay:
                    continue
            filtered.append(t)

        tr_html = []
        for idx, t in enumerate(filtered, 1):
            sp = t.get("spare_parts") or {}
            tr_html.append(
                f"<tr>"
                f"<td class='mono'>{idx}</td>"
                f"<td><strong>{_esc(sp.get('name') or '—')}</strong><br><span class='muted mono'>{_esc(sp.get('part_number') or '')}</span></td>"
                f"<td>{_st_badge(t.get('action_type'))}</td>"
                f"<td class='mono'>{_esc(t.get('qty'))}</td>"
                f"<td class='mono'>{_esc('RM ' + str(t['unit_price']) if t.get('unit_price') is not None else '—')}</td>"
                f"<td class='mono nowrap'>{_esc(t.get('action_date') or '—')}</td>"
                f"<td class='mono'>{_esc((t.get('technical_service_reports') or {}).get('report_no') or '—')}</td>"
                f"<td>{_esc((t.get('locations_customers') or {}).get('name') or '—')}</td>"
                f"<td class='mono'>{_esc(t.get('invoice_no') or '—')}</td>"
                f"<td>{_esc((t.get('users') or {}).get('name') or '—')}</td>"
                f"<td>{_esc(t.get('notes') or '—')}</td>"
                f"</tr>"
            )
        html_doc = wrap_report_html(
            "Spare Items — Used & Sold Report",
            [("Records", len(filtered))],
            ["#", "Part / SKU", "Action", "Qty", "Unit Price", "Date", "TSR No.", "Client", "Invoice No.", "By", "Notes"],
            tr_html,
        )
        log_from_request(request, "Exports & Imports", "Exported Spare Used & Sold PDF", "pdf", None, "Spare Used & Sold", f"Rows: {len(filtered)}", caller=caller)
        return render_html_to_pdf(html_doc, "chyromed_spare_used_sold_report.pdf")

    select = "*,product_models(id,model_name,brands(name)),stock_locations(id,name)"
    r = requests.get(
        f"{POSTGREST_URL}/spare_parts?select={requests.utils.quote(select)}&order=id.desc",
        timeout=15,
    )
    r.raise_for_status()
    parts = r.json()
    filtered = []
    for p in parts:
        if part_type != "all" and p.get("part_type") != part_type:
            continue
        sl_name = (p.get("stock_locations") or {}).get("name") or ""
        if stock_location != "all" and sl_name != stock_location:
            continue
        is_low = float(p.get("qty") or 0) <= float(p.get("min_qty") or 0)
        if low == "low" and not is_low:
            continue
        if q_low:
            pm = p.get("product_models") or {}
            hay = " ".join(filter(None, [
                p.get("name"), p.get("part_number"), p.get("serial_number"), p.get("part_type"),
                (pm.get("brands") or {}).get("name"), pm.get("model_name"),
                p.get("supplier_name"), sl_name, p.get("shelf_number"), p.get("description")
            ])).lower()
            if q_low not in hay:
                continue
        filtered.append(p)

    low_count = sum(1 for p in filtered if float(p.get("qty") or 0) <= float(p.get("min_qty") or 0))
    tr_html = []
    for idx, p in enumerate(filtered, 1):
        pm = p.get("product_models") or {}
        dev_str = f"{(pm.get('brands') or {}).get('name') or ''} - {pm.get('model_name') or ''}".strip(" -") or "—"
        is_low = float(p.get("qty") or 0) <= float(p.get("min_qty") or 0)
        qty_html = f"<strong>{_esc(p.get('qty'))}</strong>" + (' <span class="badge st-danger">Low</span>' if is_low else "")
        tr_html.append(
            f"<tr>"
            f"<td class='mono'>{idx}</td>"
            f"<td><strong>{_esc(p.get('name'))}</strong><br><span class='muted mono'>{_esc(p.get('part_number') or '')}</span></td>"
            f"<td><span class='badge md'>{_esc(p.get('part_type'))}</span></td>"
            f"<td>{_esc(dev_str)}</td>"
            f"<td class='mono'>{_esc(p.get('serial_number') or '—')}</td>"
            f"<td class='mono'>{qty_html}</td>"
            f"<td class='mono'>{_esc('RM ' + str(p['cost_price']) if p.get('cost_price') is not None else '—')}</td>"
            f"<td class='mono'>{_esc('RM ' + str(p['selling_price']) if p.get('selling_price') is not None else '—')}</td>"
            f"<td>{_esc((p.get('stock_locations') or {}).get('name') or '—')}</td>"
            f"<td class='mono'>{_esc(p.get('shelf_number') or '—')}</td>"
            f"<td>{_esc(p.get('supplier_name') or '—')}</td>"
            f"</tr>"
        )
    html_doc = wrap_report_html(
        "Spare Items Inventory Report",
        [("Total Items", len(filtered)), ("Low Stock", low_count)],
        ["#", "Part Name / SKU", "Type", "Device Model", "S/N", "Qty", "Cost", "Selling", "Stock Location", "Shelf", "Supplier"],
        tr_html,
    )
    log_from_request(request, "Exports & Imports", "Exported Spare Inventory PDF", "pdf", None, "Spare Inventory", f"Rows: {len(filtered)}", caller=caller)
    return render_html_to_pdf(html_doc, "chyromed_spare_inventory_report.pdf")


@app.get("/export/tsr-list-pdf")
def export_tsr_list_pdf(request: Request, client: str = "all", q: str = ""):
    caller = get_caller(request)
    select = "*,tsr_devices(*),locations_customers(id,name),users:users!technical_service_reports_created_by_user_id_fkey(id,name)"
    r = requests.get(
        f"{POSTGREST_URL}/technical_service_reports?select={requests.utils.quote(select)}&order=id.desc",
        timeout=15,
    )
    r.raise_for_status()
    tsrs = r.json()
    q_low = q.strip().lower()
    filtered = []
    caller_client_ids = {str(x) for x in (caller.get("allowed_client_ids") or [])}
    if not caller_client_ids and caller.get("client_location_id"):
        caller_client_ids.add(str(caller.get("client_location_id")))
    for t in tsrs:
        if caller.get("user_type") == "client" and str(t.get("location_customer_id")) not in caller_client_ids:
            continue
        cname = t.get("customer_name") or (t.get("locations_customers") or {}).get("name") or ""
        if client != "all" and cname != client:
            continue
        if q_low:
            hay = " ".join(filter(None, [
                t.get("report_no"), t.get("equipment_name"), t.get("serial_number"),
                cname, t.get("problem_details"), t.get("job_descriptions"),
                t.get("replacement_parts"), (t.get("users") or {}).get("name")
            ])).lower()
            if q_low not in hay:
                continue
        filtered.append(t)

    tr_html = []
    for idx, t in enumerate(filtered, 1):
        devs = sorted(t.get("tsr_devices") or [], key=lambda d: d.get("sort_order") or 0)
        if devs:
            dev_html = "<br>".join(
                f"{i+1}. {_esc(d.get('equipment_name') or '—')}" + (f" <span class='muted mono'>(S/N: {_esc(d.get('serial_number'))})</span>" if d.get("serial_number") else "")
                for i, d in enumerate(devs)
            )
        else:
            dev_html = _esc(t.get("equipment_name") or "—") + (f"<br><span class='muted mono'>S/N: {_esc(t.get('serial_number'))}</span>" if t.get("serial_number") else "")
        types = [x for x in [
            t.get("service_installation") and "Installation",
            t.get("service_repair") and "Repair",
            t.get("service_maintenance") and "Maintenance",
            t.get("service_ppm") and "PPM",
            t.get("service_others") and f"Other: {t.get('service_others')}",
        ] if x]
        type_html = " ".join(f'<span class="badge md">{_esc(x)}</span>' for x in types) or "—"
        cname = t.get("customer_name") or (t.get("locations_customers") or {}).get("name") or "—"
        tr_html.append(
            f"<tr>"
            f"<td class='mono'>{idx}</td>"
            f"<td class='mono nowrap'><strong>{_esc(t.get('report_no'))}</strong></td>"
            f"<td class='mono nowrap'>{_esc(t.get('reported_date') or '—')}</td>"
            f"<td class='mono nowrap'>{_esc(t.get('completion_date') or '—')}</td>"
            f"<td>{dev_html}</td>"
            f"<td>{_esc(cname)}</td>"
            f"<td>{type_html}</td>"
            f"<td>{_esc((t.get('problem_details') or '—')[:180])}</td>"
            f"</tr>"
        )

    html_doc = wrap_report_html(
        "Technical Service Reports Summary",
        [("Total Reports", len(filtered))],
        ["#", "Report No.", "Reported", "Completed", "Equipment / S/N", "Client", "Service Type", "Problem Details"],
        tr_html,
    )
    log_from_request(request, "Exports & Imports", "Exported TSR Summary PDF", "pdf", None, "TSR Summary", f"Rows: {len(filtered)}", caller=caller)
    return render_html_to_pdf(html_doc, "chyromed_tsr_reports.pdf")


# Local render endpoints for headless Chromium
@app.get("/tsr.html")
def serve_tsr_html(tsr_id: int | None = None):
    html = (DASHBOARD_DIR / "tsr.html").read_text(encoding="utf-8")
    wl = get_white_label_config()
    inject = f"<script>window.__WHITE_LABEL__ = {json.dumps(wl)};</script>\n"
    if tsr_id is not None:
        tsr = fetch_tsr(tsr_id)
        inject += f"<script>window.__TSR_DATA__ = {json.dumps(tsr)};</script>\n"
    html = html.replace("</head>", inject + "</head>", 1)
    return HTMLResponse(html)


@app.get("/assets/{file_path:path}")
def serve_assets(file_path: str):
    p = ASSETS_DIR / file_path
    if not p.exists():
        raise HTTPException(status_code=404)
    return FileResponse(p)


@app.get("/api/{path:path}")
def proxy_api(path: str, request: Request):
    url = f"{POSTGREST_URL}/{path}"
    r = requests.get(url, params=dict(request.query_params), timeout=10)
    return Response(content=r.content, status_code=r.status_code, media_type=r.headers.get("content-type"))
