SentinelIQ — Real Multi-source Threat Intelligence SOC
=======================================================

1. Install
   python -m pip install -r requirements.txt

2. Create .env from .env.example
   The project works immediately with Feodo Tracker and CISA KEV.
   URLhaus, AbuseIPDB and ThreatFox are optional and require their own keys.

3. Run
   python app.py

4. Open
   http://127.0.0.1:5000

REAL-TIME MODEL
---------------
This is near-real-time polling, not a fake clock. The server collects external feeds on a scheduled interval and the browser refreshes the dashboard every 10 seconds. The scheduler enforces a minimum 5-minute interval because abuse.ch recommends not fetching URLhaus/Feodo feeds more frequently than their published update cadence.

MULTITHREADING
--------------
Each source collector runs as an independent task in an 8-worker ThreadPoolExecutor. This is the project's main multithreading implementation.

SOURCES
-------
Feodo Tracker: live botnet C2 IP blocklist, no key in this project.
CISA KEV: public catalog of known exploited vulnerabilities.
URLhaus: optional, requires a free abuse.ch Auth-Key.
AbuseIPDB: optional, requires an API key.
ThreatFox: optional, requires an abuse.ch Auth-Key.

RISK MODEL
----------
The risk score is a transparent heuristic using confidence, recency, source context, indicator type and multi-source evidence. It is NOT a claim of perfect prediction or a machine-learning ground truth model. Analysts should validate high-risk indicators in context.

CSV UPLOAD
----------
CSV can contain an indicator/ioc/ip/url/domain/hash/cve column. Optional columns: type, source, confidence, first_seen, last_seen, malware/family, tags, reference, description.

SECURITY
--------
Keep API keys only in .env. Never paste keys into app.js or index.html. Do not commit .env to Git.
