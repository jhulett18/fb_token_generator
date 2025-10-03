# main.py
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from datetime import datetime, timedelta, timezone
import os
import requests
import time
import json
from typing import Dict, Optional

# -------------------- Config --------------------
DEBUG = os.getenv("DEBUG", "0") == "1"
APP_ID = os.getenv("FB_APP_ID", "")
APP_SECRET = os.getenv("FB_APP_SECRET", "")
REFRESH_WINDOW_DAYS = int(os.getenv("REFRESH_WINDOW_DAYS", "3"))
FB_GRAPH = os.getenv("FB_GRAPH_URL", "https://graph.facebook.com/v22.0/oauth/access_token")

# Upstash envs (required in production)
UPSTASH_REDIS_REST_URL = os.getenv("UPSTASH_REDIS_REST_URL", "")
UPSTASH_REDIS_REST_TOKEN = os.getenv("UPSTASH_REDIS_REST_TOKEN", "")
UPSTASH_KEY = os.getenv("UPSTASH_KEY", "fb_short_token")

# Basic sanity
if not APP_ID or not APP_SECRET:
    raise RuntimeError("Facebook credentials are not configured via environment variables.")

# -------------------- App -----------------------
app = FastAPI(
    title="Upstash Token API",
    docs_url="/docs" if DEBUG else None,
    redoc_url=None,
    openapi_url="/openapi.json" if DEBUG else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[] if not DEBUG else ["http://localhost", "http://127.0.0.1"],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

# -------------------- Small Upstash wrapper (REST) --------------------
# Simple retry/backoff for Upstash REST calls
UP_RETRIES = 3
UP_BACKOFF_BASE = 0.12  # seconds

def _upstash_call(payload: dict, timeout: float = 10.0) -> dict:
    if not UPSTASH_REDIS_REST_URL or not UPSTASH_REDIS_REST_TOKEN:
        raise RuntimeError("Upstash environment variables not set.")
    headers = {"Authorization": f"Bearer {UPSTASH_REDIS_REST_TOKEN}", "Content-Type": "application/json"}
    last_exc = None
    for attempt in range(1, UP_RETRIES + 1):
        try:
            resp = requests.post(UPSTASH_REDIS_REST_URL, json=payload, headers=headers, timeout=timeout)
            resp.raise_for_status()
            return resp.json()
        except Exception as e:
            last_exc = e
            sleep = UP_BACKOFF_BASE * (2 ** (attempt - 1))
            time.sleep(sleep)
    # If we reach here, all retries failed
    raise last_exc

def upstash_get_json(key: str) -> Optional[dict]:
    payload = {"command": "GET", "args": [key]}
    res = _upstash_call(payload)
    result = res.get("result")
    if result is None:
        return None
    try:
        return json.loads(result)
    except Exception:
        # If stored as plain string, return wrapped
        return {"access_token": result}

def upstash_set_json(key: str, obj: dict) -> None:
    value = json.dumps(obj)
    payload = {"command": "SET", "args": [key, value]}
    _upstash_call(payload)

def upstash_del(key: str) -> None:
    payload = {"command": "DEL", "args": [key]}
    _upstash_call(payload)

# -------------------- Small in-process cache --------------------
# Cache token for a short time to avoid repeated Upstash hits within serverless warm instance
_cached_token: Optional[dict] = None
_cache_expires_at: float = 0.0
CACHE_TTL_SECONDS = 20.0

def now_ts() -> float:
    return time.time()

def get_cached_token() -> Optional[dict]:
    global _cached_token, _cache_expires_at
    if _cached_token and now_ts() < _cache_expires_at:
        return _cached_token
    # load from Upstash (or return None)
    try:
        doc = upstash_get_json(UPSTASH_KEY)
    except Exception:
        # do not leak errors to callers here; let endpoints decide how to handle
        doc = None
    if doc:
        _cached_token = doc
        _cache_expires_at = now_ts() + CACHE_TTL_SECONDS
    else:
        _cached_token = None
        _cache_expires_at = 0.0
    return _cached_token

def save_token_to_store(access_token: str, end_date: str) -> dict:
    payload = {"access_token": access_token, "end_date": end_date, "updated_at": datetime.now(timezone.utc).isoformat()}
    # persist
    upstash_set_json(UPSTASH_KEY, payload)
    # update in-memory cache immediately
    global _cached_token, _cache_expires_at
    _cached_token = payload
    _cache_expires_at = now_ts() + CACHE_TTL_SECONDS
    return payload

# -------------------- Utilities --------------------
def now_iso():
    return datetime.now(timezone.utc).isoformat()

def needs_refresh(end_iso: str) -> bool:
    # Accept strings with or without trailing Z
    end = datetime.fromisoformat(end_iso.replace("Z", "+00:00"))
    return (end - datetime.now(timezone.utc)) <= timedelta(days=REFRESH_WINDOW_DAYS)

def redact_secret(s: str) -> str:
    if not isinstance(s, str) or not APP_SECRET:
        return s
    if APP_SECRET in s:
        return s.replace(APP_SECRET, "***REDACTED***")
    return s

# -------------------- Simple rate limiter (per-IP, per-instance) --------------------
WINDOW_SECONDS = 10
MAX_CALLS = 10
BUCKET: Dict[str, list] = {}  # ip -> list[timestamps]

def rate_limit(ip: str):
    now = time.time()
    arr = BUCKET.setdefault(ip, [])
    # drop old
    while arr and now - arr[0] > WINDOW_SECONDS:
        arr.pop(0)
    if len(arr) >= MAX_CALLS:
        raise HTTPException(status_code=429, detail="Too many requests, slow down.")
    arr.append(now)

# -------------------- FB exchange (kept internal) --------------------
def fb_exchange(token_in: str):
    try:
        r = requests.post(FB_GRAPH, params={
            "grant_type": "fb_exchange_token",
            "client_id": APP_ID,
            "client_secret": APP_SECRET,
            "fb_exchange_token": token_in,
        }, timeout=30)
    except Exception:
        raise HTTPException(status_code=502, detail="Upstream token exchange failed.")

    if r.status_code != 200:
        # Redact any accidental secret echoes
        _ = redact_secret(r.text)
        raise HTTPException(status_code=502, detail="Upstream token exchange returned an error.")

    data = r.json()
    access = data.get("access_token")
    if not access:
        raise HTTPException(status_code=502, detail="Upstream did not return access_token.")
    expires_in = int(data.get("expires_in", 60 * 24 * 60 * 60))  # ~60 days
    end_iso = (datetime.now(timezone.utc) + timedelta(seconds=expires_in)).isoformat()
    return access, end_iso

# -------------------- Schemas --------------------
class SeedBody(BaseModel):
    short_lived_token: str

class TokenUpdateBody(BaseModel):
    access_token: str
    end_date: str  # ISO8601

# -------------------- Routes --------------------
@app.get("/health")
def health():
    # Do not return envs, only a minimal status
    has = False
    try:
        doc = get_cached_token()
        has = doc is not None
    except Exception:
        has = False
    return {"ok": True, "has_token": has, "upstash": bool(UPSTASH_REDIS_REST_URL)}

@app.get("/token/get")
def get_token():
    doc = get_cached_token()
    if not doc:
        raise HTTPException(status_code=404, detail="No token stored.")
    return {"row": {"_id": 1, "access_token": doc["access_token"], "end_date": doc["end_date"], "updated_at": doc["updated_at"]}}

@app.post("/token/update")
def update_token(body: TokenUpdateBody, request: Request):
    rate_limit(request.client.host)
    row = save_token_to_store(body.access_token, body.end_date)
    return {"ok": True, "row": row}

@app.post("/token/seed")
def seed_token(body: SeedBody, request: Request):
    rate_limit(request.client.host)
    access, end_iso = fb_exchange(body.short_lived_token)
    row = save_token_to_store(access, end_iso)
    return {"seeded": True, "row": row}

@app.post("/token/refresh-if-needed")
def refresh_if_needed(request: Request):
    rate_limit(request.client.host)
    doc = get_cached_token()
    if not doc:
        raise HTTPException(status_code=404, detail="No token stored. Seed or update first.")
    if needs_refresh(doc["end_date"]):
        access, end_iso = fb_exchange(doc["access_token"])
        row = save_token_to_store(access, end_iso)
        return {"refreshed": True, "row": row}
    return {"refreshed": False, "row": doc}

# -------------------- Global error handler (redact & generic) --------------------
@app.exception_handler(Exception)
async def all_errors(request: Request, exc: Exception):
    detail = "Internal error."
    if isinstance(exc, HTTPException):
        return JSONResponse(status_code=exc.status_code, content={"detail": redact_secret(str(exc.detail))})
    if DEBUG:
        detail = "Internal error (DEBUG)."
    return JSONResponse(status_code=500, content={"detail": detail})
