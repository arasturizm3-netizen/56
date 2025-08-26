from flask import Flask, request, jsonify
from flask_cors import CORS
import requests, os, json, socket, re
from datetime import datetime, timedelta

app = Flask(__name__)
CORS(app)

# ===== CONFIG (env->fallback) =====
API_BASE   = os.getenv("API_BASE",   "https://api-coreprod-cluster6.obus.com.tr/api")
AUTH_BASIC = os.getenv("AUTH_BASIC", "Basic MTIzNDU2MHg2NTUwR21STG5QYXJ5bnVt")  # /client/getsession
API_TOKEN  = os.getenv("API_TOKEN",  "J07ybbhXwicJBiFP3LZzmce49vE4AM0jBWViUMgfiuA=")
PARTNER_ID = os.getenv("PARTNER_ID", "2006")
BRANCH_ID  = os.getenv("BRANCH_ID",  "37")
USER_ID    = os.getenv("USER_ID",    "330")
REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "25"))
SESSION_TTL = int(os.getenv("SESSION_TTL_SECONDS", "600"))  # 10 dk
# ==================================

# Basit session cache
SESSION_CACHE = {
    "session_id": None,
    "device_id": None,
    "ip": None,
    "expires_at": datetime.min,
}

# IPv4 doğrulama ve sanitize
_IPv4_RE = re.compile(r"^\s*(\d{1,3}\.){3}\d{1,3}\s*$")
def _sanitize_ip(raw: str | None) -> str | None:
    if not raw:
        return None
    ip = raw.split(",")[0].strip()  # "ip, proxy" -> ilk
    if ":" in ip:  # IPv6 ise reddet
        return None
    if not _IPv4_RE.match(ip):
        return None
    try:
        socket.inet_aton(ip)
        return ip
    except OSError:
        return None

def _public_ip():
    try:
        return requests.get("https://api.ipify.org", timeout=5).text.strip()
    except Exception:
        return "127.0.0.1"

def _ua():
    return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) GPT-API-Bridge/1.2"

def _headers_common(extra=None, ip=None):
    # NOTE: Bu headers sadece web/* çağrıları için. getsession için farklı header seti var.
    h = {
        "Authorization": f"Bearer {API_TOKEN}",
        "Token": API_TOKEN,  # bazı gateway'ler istiyor
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Partner-ID": PARTNER_ID,
        "Branch-ID": BRANCH_ID,
        "User-ID": USER_ID,
        "Accept-Language": "tr-TR,tr;q=0.9",
        "User-Agent": _ua(),
        "Origin": "https://api-coreprod-cluster6.obus.com.tr",
        "Referer": "https://api-coreprod-cluster6.obus.com.tr/",
    }
    if ip:
        h["X-Forwarded-For"] = ip
        h["X-Real-IP"] = ip
    if extra:
        h.update(extra)
    return h

def _now_iso_local():
    return datetime.now().strftime("%Y-%m-%dT%H:%M:%S")

def _payload_camel(start_dt, end_dt, sid, did, include_ids_in_root=False, include_token=False):
    p = {
        "data": {"startDate": start_dt, "endDate": end_dt},
        "deviceSession": {"sessionId": sid, "deviceId": did},
        "date": _now_iso_local(),
        "language": "tr-TR"
    }
    if include_token:
        p["token"] = API_TOKEN
    if include_ids_in_root:
        p.update({"partner-id": PARTNER_ID, "branch-id": BRANCH_ID, "user-id": USER_ID})
    return p

def _safe_json(resp):
    try:
        return resp.json()
    except Exception:
        return {"success": False, "raw": resp.text}

def _extract_session_ids(j):
    if not isinstance(j, dict):
        return None, None
    # root
    sid = j.get("session-id") or j.get("sessionId")
    did = j.get("device-id") or j.get("deviceId")
    if sid and did:
        return sid, did
    # data
    data = j.get("data") or {}
    if isinstance(data, dict):
        sid = data.get("session-id") or data.get("sessionId")
        did = data.get("device-id") or data.get("deviceId")
        if sid and did:
            return sid, did
        ds = data.get("device-session") or data.get("deviceSession") or {}
        if isinstance(ds, dict):
            sid = ds.get("session-id") or ds.get("sessionId")
            did = ds.get("device-id") or ds.get("deviceId")
            if sid and did:
                return sid, did
    return None, None

def get_device_session(client_ip=None):
    """Yeni session-id ve device-id al; farklı şemaları tolere eder, ham cevabı loglar."""
    url = f"{API_BASE}/client/getsession"
    ip = _sanitize_ip(client_ip) or _public_ip()
    headers = {
        "Authorization": AUTH_BASIC,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Accept-Language": "tr-TR,tr;q=0.9",
        "User-Agent": _ua(),
        "X-Forwarded-For": ip,
        "X-Real-IP": ip,
    }
    payload = {
        "type": 1,
        "connection": {"ip-address": ip, "port": "5117"},
        "browser": {"name": "Chrome"}
    }
    r = requests.post(url, headers=headers, json=payload, timeout=REQUEST_TIMEOUT)
    app.logger.info("GETSESSION -> ip=%s payload=%s", ip, payload)
    app.logger.info("GETSESSION <- %s %s", r.status_code, r.text)
    r.raise_for_status()

    j = _safe_json(r)
    sid, did = _extract_session_ids(j)
    if not sid or not did:
        raise RuntimeError(f"getsession boş döndü (session-id/device-id yok) | raw={j}")
    return sid, did, ip

def get_or_cached_session(client_ip=None, force_refresh=False):
    now = datetime.utcnow()
    if (not force_refresh
        and SESSION_CACHE["session_id"]
        and SESSION_CACHE["device_id"]
        and SESSION_CACHE["expires_at"] > now):
        return SESSION_CACHE["session_id"], SESSION_CACHE["device_id"], SESSION_CACHE["ip"]

    sid, did, ip = get_device_session(client_ip)
    SESSION_CACHE.update({
        "session_id": sid,
        "device_id": did,
        "ip": ip,
        "expires_at": now + timedelta(seconds=SESSION_TTL),
    })
    return sid, did, ip

def _try_ticket_request(url, headers, payload, tag):
    r = requests.post(url, headers=headers, json=payload, timeout=REQUEST_TIMEOUT)
    safe_headers = {k: headers[k] for k in headers if k.lower() not in ("authorization", "token")}
    app.logger.info("%s -> headers=%s", tag, safe_headers)
    app.logger.info("%s -> payload=%s", tag, payload)
    app.logger.info("%s <- %s %s", tag, r.status_code, r.text[:2000])
    j = _safe_json(r)
    return r.status_code, j

def call_ticket_list(start_dt, end_dt, sid, did, ip_hint=None):
    """
    Sabit çağrı stratejisi (saha uyumlu):
    - Headers: Authorization + Token, Partner/Branch/User, Device-Session (pipe), Session-Id & Device-Id
    - Body: camelCase, token=OFF, root ids=ON
    """
    url = f"{API_BASE}/web/getjourneyticketlist"

    def ok(j):
        if not isinstance(j, dict):
            return False
        if j.get("status") and j.get("status") != "DeviceSessionError":
            return True
        if j.get("success") is True:
            return True
        if j.get("data"):
            return True
        return False

    ip = ip_hint or _public_ip()

    headers = _headers_common(
        extra={
            "Device-Session": f"{sid}|{did}",
            "Session-Id": sid,
            "Device-Id": did,
        },
        ip=ip,
    )

    payload = _payload_camel(
        start_dt, end_dt, sid, did,
        include_ids_in_root=True,   # partner/branch/user root'ta
        include_token=False         # token body'da YOK, yalnızca header’da
    )

    code, j = _try_ticket_request(url, headers, payload, "FIXED camel+Device-Session(pipe)+root-ids tokenOFF")
    if ok(j):
        return code, j
    return code, j  # ok değilse bile ham gövdeyi döndür

def _run_with_fresh_session(start_dt, end_dt, client_ip=None):
    sid, did, ip = get_or_cached_session(client_ip, force_refresh=False)
    code, j = call_ticket_list(start_dt, end_dt, sid, did, ip_hint=ip)
    if isinstance(j, dict) and j.get("status") == "DeviceSessionError":
        app.logger.warning("DeviceSessionError alındı, session tazelenecek ve tekrar denenecek.")
        sid2, did2, ip2 = get_or_cached_session(client_ip, force_refresh=True)
        code, j = call_ticket_list(start_dt, end_dt, sid2, did2, ip_hint=ip2)
    return code, j

def _client_ip_from_request():
    raw = request.headers.get("X-Forwarded-For") or request.remote_addr
    return _sanitize_ip(raw)

@app.get("/")
def health():
    return "✅ GPT API sunucusu çalışıyor.", 200

@app.get("/api/debug/headers")
def dbg_headers():
    client_ip = _client_ip_from_request()
    return jsonify({
        "client_ip": client_ip,
        "user_agent": request.headers.get("User-Agent"),
        "all_headers": {k: v for k, v in request.headers.items()}
    })

@app.get("/api/debug/getsession")
def dbg_getsession():
    try:
        raw_param_ip = request.args.get("ip")
        param_ip = _sanitize_ip(raw_param_ip) if raw_param_ip else None
        sid, did, ip = get_or_cached_session(param_ip or _client_ip_from_request(), force_refresh=True)  # cache doldur
        return jsonify({"success": True, "session_id": sid, "device_id": did, "ip_used": ip})
    except Exception as e:
        app.logger.exception("getsession hata: %s", e)
        return jsonify({"success": False, "error": str(e)}), 500

@app.post("/api/satis-iade-ozeti")
def satis_iade_ozeti():
    try:
        body = request.get_json(silent=True) or {}
        start_date = body.get("start_date")
        end_date   = body.get("end_date")
        if not start_date or not end_date:
            return jsonify({"success": False, "error": "start_date/end_date eksik", "received": body}), 400

        start_dt = f"{start_date}T00:00:00"
        end_dt   = f"{end_date}T23:59:59"

        client_ip = _client_ip_from_request()

        code, data = _run_with_fresh_session(start_dt, end_dt, client_ip=client_ip)
        return jsonify(data), code

    except requests.HTTPError as http_err:
        app.logger.exception("HTTP hata: %s", http_err)
        try:
            resp = http_err.response
            return jsonify({"success": False, "error": "http_error", "status_code": resp.status_code, "body": resp.text}), 502
        except Exception:
            return jsonify({"success": False, "error": str(http_err)}), 502
    except Exception as e:
        app.logger.exception("Genel hata: %s", e)
        return jsonify({"success": False, "error": str(e)}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8080")))
