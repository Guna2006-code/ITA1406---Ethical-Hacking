import os, csv, io, json, sqlite3, hashlib, ipaddress, re, threading, time
from datetime import datetime, timezone, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, render_template, request, send_file
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "data", "sentineliq.db")
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

REFRESH_SECONDS = max(300, int(os.getenv("REFRESH_SECONDS", "300")))
MAX_RECORDS = max(25, int(os.getenv("MAX_RECORDS_PER_SOURCE", "200")))
TIMEOUT = max(5, int(os.getenv("REQUEST_TIMEOUT", "25")))
URLHAUS_KEY = os.getenv("URLHAUS_AUTH_KEY", "").strip()
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
MISP_URL = os.getenv("MISP_URL", "").strip().rstrip("/")
MISP_KEY = os.getenv("MISP_API_KEY", "").strip()
THREATFOX_KEY = os.getenv("THREATFOX_AUTH_KEY", "").strip()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

state_lock = threading.Lock()
collection_state = {
    "running": False,
    "started_at": None,
    "finished_at": None,
    "last_duration_ms": 0,
    "last_error": None,
    "next_sync": None,
    "cycle": 0,
    "workers": 8,
}

SOURCES = [
    {"key": "feodo", "name": "Feodo Tracker", "kind": "Botnet C2 IPs", "requires_key": False},
    {"key": "urlhaus", "name": "URLhaus", "kind": "Malware URLs", "requires_key": True},
    {"key": "cisa", "name": "CISA KEV", "kind": "Known exploited vulnerabilities", "requires_key": False},
    {"key": "abuseipdb", "name": "AbuseIPDB", "kind": "Abusive IP reputation", "requires_key": True},
    {"key": "threatfox", "name": "ThreatFox", "kind": "Malware IOCs", "requires_key": True},
]


def utcnow():
    return datetime.now(timezone.utc)


def iso(dt=None):
    return (dt or utcnow()).astimezone(timezone.utc).isoformat(timespec="seconds")


def db():
    con = sqlite3.connect(DB_PATH, timeout=30)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS indicators (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fingerprint TEXT UNIQUE NOT NULL,
        indicator TEXT NOT NULL,
        indicator_type TEXT NOT NULL,
        source TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence REAL NOT NULL DEFAULT 0,
        risk_score REAL NOT NULL DEFAULT 0,
        first_seen TEXT,
        last_seen TEXT,
        malware TEXT,
        tags TEXT,
        reference TEXT,
        description TEXT,
        raw_json TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_indicator ON indicators(indicator);
    CREATE INDEX IF NOT EXISTS idx_source ON indicators(source);
    CREATE INDEX IF NOT EXISTS idx_risk ON indicators(risk_score DESC);
    CREATE TABLE IF NOT EXISTS source_runs (
        source TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        records INTEGER NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        last_success TEXT,
        message TEXT
    );
    CREATE TABLE IF NOT EXISTS sync_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        started_at TEXT,
        finished_at TEXT,
        duration_ms INTEGER,
        inserted INTEGER,
        updated INTEGER,
        errors INTEGER
    );
    """)
    con.commit()
    con.close()


def clean_indicator(value):
    if value is None:
        return ""
    value = str(value).strip()
    if not value:
        return ""
    return value[:1000]


def classify_indicator(value, declared=None):
    v = value.strip()
    d = (declared or "").lower()
    if d:
        mapping = {
            "ip": "IP", "ipv4": "IP", "ipv6": "IP", "ip:port": "IP:PORT",
            "domain": "DOMAIN", "url": "URL", "sha256": "SHA256", "sha1": "SHA1", "md5": "MD5",
            "vulnerability": "CVE"
        }
        if d in mapping:
            return mapping[d]
    try:
        ipaddress.ip_address(v.split(":")[0] if ":" in v and v.count(":") == 1 else v)
        return "IP:PORT" if re.match(r"^\[[0-9a-fA-F:]+\]:\d+$|^[0-9.]+:\d+$", v) else "IP"
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fA-F]{64}", v): return "SHA256"
    if re.fullmatch(r"[0-9a-fA-F]{40}", v): return "SHA1"
    if re.fullmatch(r"[0-9a-fA-F]{32}", v): return "MD5"
    if v.upper().startswith("CVE-"): return "CVE"
    if v.lower().startswith(("http://", "https://")): return "URL"
    if re.fullmatch(r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}", v): return "DOMAIN"
    return "OTHER"


def severity_from_score(score):
    score = float(score or 0)
    if score >= 85: return "CRITICAL"
    if score >= 65: return "HIGH"
    if score >= 40: return "MEDIUM"
    return "LOW"


def parse_dt(value):
    if not value:
        return None
    s = str(value).strip().replace("Z", "+00:00")
    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            if fmt is None:
                dt = datetime.fromisoformat(s)
            else:
                dt = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
            if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except Exception:
            continue
    return None


def recency_score(last_seen):
    dt = parse_dt(last_seen)
    if not dt: return 25
    hours = max(0, (utcnow() - dt).total_seconds() / 3600)
    if hours <= 6: return 100
    if hours <= 24: return 85
    if hours <= 72: return 65
    if hours <= 168: return 45
    return 25


def risk_score(confidence, source, last_seen, indicator_type, multi_source=1):
    conf = max(0, min(100, float(confidence or 0)))
    rec = recency_score(last_seen)
    source_bonus = min(12, max(0, multi_source - 1) * 6)
    type_bonus = {"IP": 8, "IP:PORT": 10, "URL": 9, "DOMAIN": 8, "SHA256": 7, "SHA1": 6, "MD5": 5, "CVE": 7}.get(indicator_type, 3)
    source_bonus += {"Feodo Tracker": 8, "URLhaus": 8, "ThreatFox": 7, "AbuseIPDB": 6, "CISA KEV": 7}.get(source, 3)
    score = 0.52 * conf + 0.23 * rec + type_bonus + source_bonus
    return round(min(100, score), 1)


def http_get(url, **kwargs):
    headers = kwargs.pop("headers", {})
    headers.setdefault("User-Agent", "SentinelIQ-Research/1.0")
    r = requests.get(url, headers=headers, timeout=TIMEOUT, **kwargs)
    r.raise_for_status()
    return r


def collect_feodo():
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
    r = http_get(url)
    payload = r.json()
    if isinstance(payload, dict):
        rows = payload.get("data") or payload.get("iocs") or payload.get("results") or []
    else:
        rows = payload
    out = []
    for row in rows[:MAX_RECORDS]:
        if isinstance(row, str):
            ip = row; row = {}
        else:
            ip = row.get("ip_address") or row.get("ip") or row.get("ipAddress")
        if not ip: continue
        last = row.get("last_online") or row.get("last_seen") or row.get("first_seen") or iso()
        out.append({
            "indicator": clean_indicator(ip), "indicator_type": "IP", "source": "Feodo Tracker",
            "confidence": 95, "last_seen": last, "first_seen": row.get("first_seen"),
            "malware": row.get("malware") or row.get("malware_family") or "Botnet C2",
            "tags": row.get("status") or "botnet-c2", "reference": "https://feodotracker.abuse.ch/",
            "description": "Botnet command-and-control IP indicator from Feodo Tracker.", "raw": row
        })
    return out


def collect_urlhaus():
    if not URLHAUS_KEY:
        raise RuntimeError("URLhaus Auth-Key is not configured. Add URLHAUS_AUTH_KEY to .env")
    url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{URLHAUS_KEY}/recent.csv"
    r = http_get(url, headers={"Accept": "text/csv"})
    text = r.text
    rows = []
    for line in text.splitlines():
        if not line or line.startswith("#"): continue
        rows.append(line)
    reader = csv.DictReader(io.StringIO("\n".join(rows)))
    out = []
    for row in list(reader)[:MAX_RECORDS]:
        value = row.get("url") or row.get("URL") or row.get("urlhaus_url")
        if not value: continue
        last = row.get("dateadded") or row.get("last_online") or iso()
        out.append({
            "indicator": clean_indicator(value), "indicator_type": "URL", "source": "URLhaus",
            "confidence": 92, "last_seen": last, "first_seen": row.get("dateadded"),
            "malware": row.get("threat") or row.get("tags") or "Malware URL",
            "tags": row.get("tags") or row.get("signature") or "malware",
            "reference": "https://urlhaus.abuse.ch/", "description": "URLhaus malware distribution URL.", "raw": row
        })
    return out


def collect_cisa():
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    r = http_get(url)
    payload = r.json()
    rows = payload.get("vulnerabilities", [])
    out = []
    for row in rows[:MAX_RECORDS]:
        cve = row.get("cveID")
        if not cve: continue
        score = 90 if str(row.get("knownRansomwareCampaignUse", "")).lower() == "known" else 80
        out.append({
            "indicator": cve, "indicator_type": "CVE", "source": "CISA KEV",
            "confidence": score, "last_seen": row.get("dateAdded") or iso(), "first_seen": row.get("dateAdded"),
            "malware": row.get("product") or row.get("vendorProject") or "Known exploited vulnerability",
            "tags": "known-exploited,ransomware" if str(row.get("knownRansomwareCampaignUse", "")).lower() == "known" else "known-exploited",
            "reference": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "description": row.get("shortDescription") or "CISA Known Exploited Vulnerability.", "raw": row
        })
    # newest entries first
    out.sort(key=lambda x: parse_dt(x.get("first_seen")) or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    return out[:MAX_RECORDS]


def collect_abuseipdb():
    if not ABUSE_KEY:
        raise RuntimeError("AbuseIPDB API key is not configured.")
    r = http_get("https://api.abuseipdb.com/api/v2/blacklist", params={"confidenceMinimum": 90, "limit": min(MAX_RECORDS, 10000)}, headers={"Key": ABUSE_KEY, "Accept": "application/json"})
    payload = r.json()
    rows = payload.get("data", [])
    out = []
    for row in rows[:MAX_RECORDS]:
        ip = row.get("ipAddress")
        if not ip: continue
        conf = float(row.get("abuseConfidenceScore") or 0)
        out.append({
            "indicator": ip, "indicator_type": "IP", "source": "AbuseIPDB", "confidence": conf,
            "last_seen": row.get("lastReportedAt") or iso(), "first_seen": None,
            "malware": "Abusive IP", "tags": "abuse-reported", "reference": "https://www.abuseipdb.com/",
            "description": "IP address listed by AbuseIPDB based on abuse reports.", "raw": row
        })
    return out


def collect_threatfox():
    if not THREATFOX_KEY:
        raise RuntimeError("ThreatFox Auth-Key is not configured.")
    r = requests.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "get_iocs", "days": 3}, headers={"Auth-Key": THREATFOX_KEY, "User-Agent": "SentinelIQ-Research/1.0"}, timeout=TIMEOUT)
    r.raise_for_status()
    payload = r.json()
    if payload.get("query_status") != "ok":
        raise RuntimeError(payload.get("query_status", "ThreatFox query failed"))
    out = []
    for row in (payload.get("data") or [])[:MAX_RECORDS]:
        ioc = row.get("ioc")
        if not ioc: continue
        itype = classify_indicator(ioc, row.get("ioc_type"))
        conf = float(row.get("confidence_level") or 0)
        out.append({
            "indicator": clean_indicator(ioc), "indicator_type": itype, "source": "ThreatFox", "confidence": conf,
            "last_seen": row.get("last_seen") or row.get("first_seen") or iso(), "first_seen": row.get("first_seen"),
            "malware": row.get("malware_printable") or row.get("malware") or "Unknown malware",
            "tags": ",".join(row.get("tags") or []), "reference": row.get("reference") or "https://threatfox.abuse.ch/",
            "description": row.get("threat_type_desc") or "ThreatFox malware IOC.", "raw": row
        })
    return out


COLLECTORS = {
    "feodo": collect_feodo,
    "urlhaus": collect_urlhaus,
    "cisa": collect_cisa,
    "abuseipdb": collect_abuseipdb,
    "threatfox": collect_threatfox,
}


def save_records(records):
    if not records: return 0, 0
    con = db()
    cur = con.cursor()
    inserted = updated = 0
    now = iso()
    # determine multi-source count against current DB + incoming batch
    counts = {}
    for r in records:
        key = r["indicator"].lower()
        counts.setdefault(key, set()).add(r["source"])
    for r in records:
        fp = hashlib.sha256((r["source"] + "|" + r["indicator"].lower()).encode()).hexdigest()
        cur.execute("SELECT id, confidence, risk_score, first_seen, last_seen, source FROM indicators WHERE fingerprint=?", (fp,))
        existing = cur.fetchone()
        msrc = len(counts.get(r["indicator"].lower(), set()))
        score = risk_score(r["confidence"], r["source"], r.get("last_seen"), r["indicator_type"], msrc)
        severity = severity_from_score(score)
        payload = json.dumps(r.get("raw", {}), ensure_ascii=False)[:12000]
        if existing:
            cur.execute("""UPDATE indicators SET confidence=?, risk_score=?, severity=?, last_seen=?, malware=?, tags=?, reference=?, description=?, raw_json=?, updated_at=? WHERE fingerprint=?""",
                        (r["confidence"], score, severity, r.get("last_seen"), r.get("malware"), r.get("tags"), r.get("reference"), r.get("description"), payload, now, fp))
            updated += 1
        else:
            cur.execute("""INSERT INTO indicators(fingerprint,indicator,indicator_type,source,severity,confidence,risk_score,first_seen,last_seen,malware,tags,reference,description,raw_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (fp,r["indicator"],r["indicator_type"],r["source"],severity,r["confidence"],score,r.get("first_seen"),r.get("last_seen"),r.get("malware"),r.get("tags"),r.get("reference"),r.get("description"),payload,now,now))
            inserted += 1
    con.commit(); con.close()
    return inserted, updated


def source_run(key, status, records, duration_ms, message=""):
    con = db()
    con.execute("""INSERT INTO source_runs(source,status,records,duration_ms,last_success,message) VALUES(?,?,?,?,?,?)
                   ON CONFLICT(source) DO UPDATE SET status=excluded.status, records=excluded.records, duration_ms=excluded.duration_ms, last_success=excluded.last_success, message=excluded.message""",
                (key,status,len(records),duration_ms,iso() if status == "online" else None,message))
    con.commit(); con.close()


def run_collection(force=False):
    with state_lock:
        if collection_state["running"] and not force:
            return {"ok": False, "message": "A synchronization is already running."}
        collection_state["running"] = True
        collection_state["started_at"] = iso()
        collection_state["last_error"] = None
    started = time.perf_counter()
    all_records = []
    errors = 0
    results = {}
    with ThreadPoolExecutor(max_workers=8, thread_name_prefix="ti-worker") as pool:
        futures = {pool.submit(COLLECTORS[s["key"]]): s for s in SOURCES}
        for future in as_completed(futures):
            source = futures[future]
            key = source["key"]
            t0 = time.perf_counter()
            try:
                records = future.result()
                ms = int((time.perf_counter()-t0)*1000)
                results[key] = {"status":"online","records":len(records),"duration_ms":ms,"message":"Live feed collected"}
                source_run(key,"online",records,ms,"Live feed collected")
                all_records.extend(records)
            except Exception as exc:
                errors += 1
                ms = int((time.perf_counter()-t0)*1000)
                results[key] = {"status":"error","records":0,"duration_ms":ms,"message":str(exc)[:240]}
                source_run(key,"error",[],ms,str(exc)[:240])
    inserted, updated = save_records(all_records)
    elapsed = int((time.perf_counter()-started)*1000)
    finished = iso()
    con = db()
    con.execute("INSERT INTO sync_runs(started_at,finished_at,duration_ms,inserted,updated,errors) VALUES(?,?,?,?,?,?)", (collection_state["started_at"],finished,elapsed,inserted,updated,errors))
    con.commit(); con.close()
    with state_lock:
        collection_state["running"] = False
        collection_state["finished_at"] = finished
        collection_state["last_duration_ms"] = elapsed
        collection_state["cycle"] += 1
        collection_state["next_sync"] = iso(utcnow()+timedelta(seconds=REFRESH_SECONDS))
        collection_state["last_error"] = f"{errors} source(s) failed" if errors else None
    return {"ok": True, "inserted": inserted, "updated": updated, "errors": errors, "duration_ms": elapsed, "sources": results}


def scheduler():
    # Initial sync is intentionally delayed briefly so Flask can start first.
    time.sleep(2)
    while True:
        try:
            if not collection_state["running"]:
                run_collection()
        except Exception as exc:
            with state_lock:
                collection_state["last_error"] = str(exc)
                collection_state["running"] = False
        time.sleep(REFRESH_SECONDS)


def dashboard_payload():
    con = db()
    total = con.execute("SELECT COUNT(*) c FROM indicators").fetchone()["c"]
    critical = con.execute("SELECT COUNT(*) c FROM indicators WHERE severity='CRITICAL'").fetchone()["c"]
    high = con.execute("SELECT COUNT(*) c FROM indicators WHERE severity='HIGH'").fetchone()["c"]
    avg = con.execute("SELECT COALESCE(AVG(risk_score),0) a FROM indicators").fetchone()["a"]
    recent = [dict(r) for r in con.execute("SELECT indicator,indicator_type,source,severity,confidence,risk_score,last_seen,malware,tags,reference FROM indicators ORDER BY risk_score DESC, updated_at DESC LIMIT 12").fetchall()]
    by_type = [dict(r) for r in con.execute("SELECT indicator_type label, COUNT(*) value FROM indicators GROUP BY indicator_type ORDER BY value DESC").fetchall()]
    by_source = [dict(r) for r in con.execute("SELECT source label, COUNT(*) value FROM indicators GROUP BY source ORDER BY value DESC").fetchall()]
    by_sev = [dict(r) for r in con.execute("SELECT severity label, COUNT(*) value FROM indicators GROUP BY severity ORDER BY value DESC").fetchall()]
    sources = [dict(r) for r in con.execute("SELECT source,status,records,duration_ms,last_success,message FROM source_runs ORDER BY source").fetchall()]
    # campaign clusters by malware/tag; this is a transparent heuristic, not attribution.
    campaigns = []
    rows = con.execute("SELECT malware, tags, source, COUNT(*) n, AVG(risk_score) avg_risk FROM indicators WHERE malware IS NOT NULL AND malware!='' GROUP BY malware HAVING COUNT(*) >= 2 ORDER BY n DESC, avg_risk DESC LIMIT 10").fetchall()
    for r in rows:
        campaigns.append({"name": r["malware"], "indicators": r["n"], "avg_risk": round(r["avg_risk"],1), "source": r["source"]})
    con.close()
    with state_lock:
        state = dict(collection_state)
    return {"metrics":{"total":total,"critical":critical,"high":high,"avg_risk":round(avg,1)},"recent":recent,"by_type":by_type,"by_source":by_source,"by_severity":by_sev,"sources":sources,"campaigns":campaigns,"state":state,"refresh_seconds":REFRESH_SECONDS}


@app.route("/")
def index():
    return render_template("index.html", refresh_seconds=REFRESH_SECONDS)

@app.get("/api/dashboard")
def api_dashboard():
    return jsonify(dashboard_payload())

@app.post("/api/sync")
def api_sync():
    result = run_collection(force=False)
    return jsonify(result), (200 if result.get("ok") else 409)

@app.get("/api/indicators")
def api_indicators():
    q = request.args.get("q", "").strip()
    sev = request.args.get("severity", "ALL").upper()
    limit = min(500, max(10, int(request.args.get("limit", 200))))
    con = db()
    sql = "SELECT indicator,indicator_type,source,severity,confidence,risk_score,first_seen,last_seen,malware,tags,reference,description FROM indicators WHERE 1=1"
    args=[]
    if q:
        sql += " AND (indicator LIKE ? OR source LIKE ? OR malware LIKE ? OR tags LIKE ?)"; args += [f"%{q}%"]*4
    if sev != "ALL": sql += " AND severity=?"; args.append(sev)
    sql += " ORDER BY risk_score DESC, updated_at DESC LIMIT ?"; args.append(limit)
    rows=[dict(r) for r in con.execute(sql,args).fetchall()]; con.close()
    return jsonify(rows)

@app.get("/api/graph")
def api_graph():
    con=db()
    rows=[dict(r) for r in con.execute("SELECT indicator,indicator_type,source,severity,risk_score,malware,tags FROM indicators ORDER BY risk_score DESC LIMIT 80").fetchall()]
    con.close()
    nodes=[]; edges=[]; seen={}
    for r in rows:
        nid=hashlib.md5((r["source"]+"|"+r["indicator"]).encode()).hexdigest()[:10]
        seen[r["indicator"].lower()] = nid
        nodes.append({"id":nid,"label":r["indicator"],"type":r["indicator_type"],"source":r["source"],"risk":r["risk_score"],"severity":r["severity"],"malware":r["malware"]})
    # Connect records sharing malware family or tag. Cap edges to keep graph readable.
    for i,a in enumerate(rows):
        for b in rows[i+1:]:
            shared=[]
            if a.get("malware") and b.get("malware") and a["malware"].strip().lower()==b["malware"].strip().lower(): shared.append("same malware")
            at=set(x.strip().lower() for x in str(a.get("tags") or "").split(",") if x.strip())
            bt=set(x.strip().lower() for x in str(b.get("tags") or "").split(",") if x.strip())
            if at & bt: shared.append("shared tag")
            if shared and len(edges)<160:
                edges.append({"source":seen.get(a["indicator"].lower()),"target":seen.get(b["indicator"].lower()),"label":" + ".join(shared)})
    return jsonify({"nodes":nodes,"edges":edges})

@app.get("/api/sources")
def api_sources():
    con=db(); rows=[dict(r) for r in con.execute("SELECT * FROM source_runs ORDER BY source").fetchall()]; con.close(); return jsonify(rows)

@app.post("/api/upload")
def api_upload():
    file=request.files.get("file")
    if not file or not file.filename.lower().endswith(".csv"):
        return jsonify({"error":"Upload a CSV file."}),400
    content=file.read().decode("utf-8-sig",errors="replace")
    reader=csv.DictReader(io.StringIO(content))
    records=[]
    for row in reader:
        value=row.get("indicator") or row.get("ioc") or row.get("ip") or row.get("url") or row.get("domain") or row.get("hash") or row.get("cve") or row.get("cve_id")
        if not value: continue
        source=row.get("source") or "Uploaded Feed"
        itype=classify_indicator(value,row.get("type") or row.get("indicator_type") or row.get("ioc_type"))
        conf=float(row.get("confidence") or row.get("confidence_level") or 70)
        records.append({"indicator":clean_indicator(value),"indicator_type":itype,"source":source,"confidence":conf,"first_seen":row.get("first_seen") or row.get("date_added"),"last_seen":row.get("last_seen") or row.get("last_reported") or row.get("date_added") or iso(),"malware":row.get("malware") or row.get("family") or "Uploaded intelligence","tags":row.get("tags") or "uploaded","reference":row.get("reference") or "User uploaded CSV","description":row.get("description") or "User-provided threat intelligence.","raw":row})
    inserted,updated=save_records(records)
    return jsonify({"ok":True,"rows":len(records),"inserted":inserted,"updated":updated})

@app.get("/api/export")
def export_csv():
    con=db(); rows=con.execute("SELECT indicator,indicator_type,source,severity,confidence,risk_score,first_seen,last_seen,malware,tags,reference,description FROM indicators ORDER BY risk_score DESC").fetchall(); con.close()
    out=io.StringIO(); writer=csv.writer(out); writer.writerow(rows[0].keys() if rows else ["indicator"])
    for r in rows: writer.writerow(list(r))
    mem=io.BytesIO(out.getvalue().encode("utf-8")); mem.seek(0)
    return send_file(mem,mimetype="text/csv",as_attachment=True,download_name="sentineliq_correlated_intelligence.csv")

@app.get("/api/health")
def health():
    return jsonify({"ok":True,"time":iso(),"db":os.path.exists(DB_PATH),"refresh_seconds":REFRESH_SECONDS,"workers":8})

init_db()
threading.Thread(target=scheduler, daemon=True).start()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
