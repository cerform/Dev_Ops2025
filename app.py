from __future__ import annotations

from flask import Flask, request, jsonify
import socket, ssl, idna, re
from datetime import datetime, timezone
import requests

# robust X.509 parsing
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from ssl import DER_cert_to_PEM_cert

# Вариант А: статика по пути /static/...
app = Flask(__name__, static_folder="static", static_url_path="/static")

# ---------- helpers ----------

def normalize_target(raw: str) -> tuple[str, str, int]:
    s = (raw or "").strip()
    if not s:
        raise ValueError("domain parameter is empty")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s):
        s = "https://" + s
    m = re.match(r"^(https?)://([^/]+)", s)
    if not m:
        raise ValueError("invalid URL")
    scheme, hostport = m.group(1), m.group(2)
    if "@" in hostport:
        hostport = hostport.split("@", 1)[1]
    if ":" in hostport:
        host, port_str = hostport.rsplit(":", 1)
        port = int(port_str)
    else:
        host, port = hostport, (443 if scheme == "https" else 80)
    host = host.strip("[]")
    if not host:
        raise ValueError("empty host")
    return scheme, host, port


def fetch_http_status(scheme: str, host: str, port: int, timeout=6) -> dict:
    url = f"{scheme}://{host}:{port}/"
    try:
        r = requests.get(url, allow_redirects=True, timeout=timeout)
        return {"code": r.status_code, "ok": r.ok, "final_url": r.url}
    except requests.exceptions.SSLError as e:
        return {"code": None, "ok": False, "error": f"ssl_error: {e.__class__.__name__}"}
    except requests.exceptions.RequestException as e:
        return {"code": None, "ok": False, "error": f"http_error: {e.__class__.__name__}"}


def fetch_tls_cert(host: str, port: int = 443, timeout=6) -> dict:
    out = {"present": False}
    try:
        server_idna = idna.encode(host).decode("ascii")
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((server_idna, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_idna) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                pem_cert = DER_cert_to_PEM_cert(der_cert)
        cert = x509.load_pem_x509_certificate(pem_cert.encode(), default_backend())
        issuer = cert.issuer.rfc4514_string()
        subject = cert.subject.rfc4514_string()
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
        days_remaining = (not_after - datetime.now(timezone.utc)).days
        out.update({
            "present": True,
            "issuer": issuer,
            "subject": subject,
            "not_before": not_before.strftime("%Y-%m-%d %H:%M:%S %Z"),
            "not_after": not_after.strftime("%Y-%m-%d %H:%M:%S %Z"),
            "days_remaining": days_remaining,
        })
    except Exception as e:
        out.update({"error": f"{type(e).__name__}: {e}"})
    return out


def compute_health(http_info: dict, tls_info: dict, scheme: str) -> dict:
    http_ok = bool(http_info.get("ok"))
    tls_ok = True
    if scheme == "https":
        tls_ok = bool(tls_info.get("present")) and \
                 (tls_info.get("days_remaining") is not None) and \
                 (tls_info["days_remaining"] >= 7)
    healthy = http_ok and tls_ok
    reasons = []
    if not http_ok:
        reasons.append("HTTP not OK")
    if scheme == "https" and not tls_ok:
        if not tls_info.get("present"):
            reasons.append("TLS cert missing")
        elif tls_info.get("days_remaining") is None:
            reasons.append("TLS expiry unknown")
        elif tls_info["days_remaining"] < 7:
            reasons.append("TLS expires <7d")
    return {"healthy": healthy, "reasons": reasons}

# ---------- routes ----------

@app.get("/")
def home():

    return app.send_static_file("index.html")

@app.get("/api/check")
def api_check():
    domain = request.args.get("domain", "").strip()
    try:
        scheme, host, port = normalize_target(domain)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    http_info = fetch_http_status(scheme, host, port)
    tls_info = fetch_tls_cert(host, 443 if scheme == "https" else port) if scheme == "https" else {"present": False}
    health = compute_health(http_info, tls_info, scheme)
    return jsonify({
        "input": {"domain": domain, "scheme": scheme, "host": host, "port": port},
        "http": http_info,
        "tls": tls_info,
        "health": health,
    })

@app.get("/health")
def health_ep():
    return jsonify({"status": "ok"})

if __name__ == "__main__":
    print(app.url_map)
    app.run(host="0.0.0.0", port=5000, debug=True)
