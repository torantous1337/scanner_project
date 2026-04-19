"""
scanner.py
----------
Background worker that:
1. Polls the SQLite database for Scans with status='Pending'.
2. Runs Nmap on the target host and parses the results.
3. For each discovered service, checks the VulnerabilityCache before
   calling the NVD CVE API, then stores the results.
4. Updates the Scan status and stores all discovered Services and
   Vulnerabilities back into the database.

This worker is started as a daemon thread from app.py so the Flask
web server never blocks while a potentially slow Nmap scan is running.

Design principle: NO Celery, NO Redis — a simple threading.Thread +
SQLite polling loop is enough for an undergraduate-level project.
"""

import json
import logging
import threading
import time

import nmap
import requests

from models import CAIRO_TZ, Host, Scan, Service, Vulnerability, VulnerabilityCache, cairo_now, db

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("scanner")

# ── NVD CVE API (free, no API key required for basic usage) ──────────────────
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# Delay between API calls to respect the NVD rate limit (5 req/30 s without key)
NVD_REQUEST_DELAY = 6  # seconds

# How long to wait between polling loops (seconds)
POLL_INTERVAL = 5


# ── CVE API helper ────────────────────────────────────────────────────────────

def fetch_cves_from_nvd(service_key: str) -> list[dict]:
    """
    Query the NVD CVE API for CVEs matching *service_key*.

    Returns a list of simplified CVE dicts:
        [{"cve_id": "CVE-XXXX-XXXXX",
          "severity": "HIGH",
          "cvss_score": 7.5,
          "description": "…"}, …]

    Returns an empty list on any error so that failures are non-fatal.
    """
    params = {
        "keywordSearch": service_key,
        "resultsPerPage": 20,  # fetch up to 20 CVEs per service
    }

    try:
        logger.info("Querying NVD API for: %s", service_key)
        response = requests.get(NVD_API_URL, params=params, timeout=15)
        response.raise_for_status()
        data = response.json()
    except requests.RequestException as exc:
        logger.warning("NVD API request failed for '%s': %s", service_key, exc)
        return []

    cves: list[dict] = []
    for item in data.get("vulnerabilities", []):
        cve_obj = item.get("cve", {})
        cve_id = cve_obj.get("id", "")

        # Pull the English description
        descriptions = cve_obj.get("descriptions", [])
        description = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"), ""
        )

        # Pull CVSS v3.1 score + severity, fall back to v2.0
        metrics = cve_obj.get("metrics", {})
        cvss_score = None
        severity = None

        if "cvssMetricV31" in metrics:
            m = metrics["cvssMetricV31"][0].get("cvssData", {})
            cvss_score = m.get("baseScore")
            severity = m.get("baseSeverity")
        elif "cvssMetricV30" in metrics:
            m = metrics["cvssMetricV30"][0].get("cvssData", {})
            cvss_score = m.get("baseScore")
            severity = m.get("baseSeverity")
        elif "cvssMetricV2" in metrics:
            m = metrics["cvssMetricV2"][0].get("cvssData", {})
            cvss_score = m.get("baseScore")
            # v2 uses a different severity label field
            severity = metrics["cvssMetricV2"][0].get("baseSeverity")

        cves.append(
            {
                "cve_id": cve_id,
                "severity": (severity or "UNKNOWN").upper(),
                "cvss_score": cvss_score,
                "description": description,
            }
        )

    logger.info("NVD returned %d CVEs for '%s'", len(cves), service_key)
    return cves


def get_cves_for_service(service_key: str, app_context: "flask.ctx.AppContext") -> list[dict]:  # type: ignore[name-defined]
    """
    Return CVE data for *service_key*, using the DB cache when possible.

    The function runs inside the provided *app_context* so that it can
    access the SQLAlchemy session.
    """
    with app_context:
        # 1. Check the cache first
        cached = VulnerabilityCache.query.filter_by(service_key=service_key).first()
        if cached:
            logger.info("Cache HIT for '%s'", service_key)
            return json.loads(cached.cve_json)

        # 2. Cache MISS — call the NVD API
        cves = fetch_cves_from_nvd(service_key)

        # Respect NVD rate-limit even on empty results
        time.sleep(NVD_REQUEST_DELAY)

        # 3. Store result in cache (even if empty, to avoid repeat calls)
        entry = VulnerabilityCache(
            service_key=service_key,
            cve_json=json.dumps(cves),
        )
        db.session.add(entry)
        db.session.commit()
        logger.info("Cache MISS — stored %d CVEs for '%s'", len(cves), service_key)

        return cves


# ── Nmap scanner ──────────────────────────────────────────────────────────────

def run_nmap_scan(ip_address: str, scan_args: str) -> dict:
    """
    Run Nmap on *ip_address* with *scan_args* and return the raw
    python-nmap result dictionary for that host.

    Raises RuntimeError if Nmap fails or the host is not found.
    """
    nm = nmap.PortScanner()
    logger.info("Starting Nmap scan: nmap %s %s", scan_args, ip_address)
    nm.scan(hosts=ip_address, arguments=scan_args)

    if ip_address not in nm.all_hosts():
        # Nmap completed but found no information for this IP
        raise RuntimeError(f"Nmap found no data for host {ip_address}")

    return nm[ip_address]


def parse_nmap_host(nm_host: dict) -> dict:
    """
    Parse the python-nmap host dict into a tidy structure used by the
    DB-writing code below.

    Returns:
        {
          "mac": str | None,
          "os": str | None,
          "services": [
              {"port": int, "protocol": str, "state": str,
               "service_name": str, "product": str,
               "version": str, "extra_info": str},
              …
          ]
        }
    """
    result = {"mac": None, "os": None, "services": []}

    # MAC address (available on local network scans)
    addresses = nm_host.get("addresses", {})
    result["mac"] = addresses.get("mac")

    # OS detection
    osmatch_list = nm_host.get("osmatch", [])
    if osmatch_list:
        result["os"] = osmatch_list[0].get("name")

    # Open ports / services
    for proto in nm_host.all_protocols():
        ports = nm_host[proto].keys()
        for port in sorted(ports):
            port_info = nm_host[proto][port]
            result["services"].append(
                {
                    "port": int(port),
                    "protocol": proto,
                    "state": port_info.get("state", ""),
                    "service_name": port_info.get("name", ""),
                    "product": port_info.get("product", ""),
                    "version": port_info.get("version", ""),
                    "extra_info": port_info.get("extrainfo", ""),
                }
            )

    return result


# ── Main worker loop ──────────────────────────────────────────────────────────

def process_scan(scan_id: int, flask_app) -> None:
    """
    Execute a single pending scan identified by *scan_id*.

    All DB operations use a fresh application context so this function
    can be called safely from a background thread.
    """
    with flask_app.app_context():
        scan = Scan.query.get(scan_id)
        if scan is None:
            logger.error("Scan id=%d not found in DB — skipping.", scan_id)
            return

        host = scan.host

        # ── Mark as Running ───────────────────────────────────────────────
        scan.status = "Running"
        scan.started_at = cairo_now()
        db.session.commit()

        try:
            # ── Run Nmap ──────────────────────────────────────────────────
            nm_host = run_nmap_scan(host.ip_address, scan.scan_args or "-sV")
            parsed = parse_nmap_host(nm_host)

            # ── Update host metadata ──────────────────────────────────────
            if parsed["mac"]:
                host.mac_address = parsed["mac"]
            if parsed["os"]:
                host.os_info = parsed["os"]
            db.session.commit()

            # ── Persist services + look up CVEs ───────────────────────────
            for svc_data in parsed["services"]:
                svc = Service(
                    scan_id=scan.id,
                    port=svc_data["port"],
                    protocol=svc_data["protocol"],
                    state=svc_data["state"],
                    service_name=svc_data["service_name"],
                    product=svc_data["product"],
                    version=svc_data["version"],
                    extra_info=svc_data["extra_info"],
                )
                db.session.add(svc)
                db.session.flush()  # get svc.id before committing

                # Only query CVEs for *open* ports with a known product/version
                if svc.state == "open" and svc.service_key not in ("unknown", ""):
                    cves = get_cves_for_service(svc.service_key, flask_app.app_context())
                    for cve_data in cves:
                        vuln = Vulnerability(
                            service_id=svc.id,
                            cve_id=cve_data["cve_id"],
                            severity=cve_data["severity"],
                            cvss_score=cve_data["cvss_score"],
                            description=cve_data["description"],
                        )
                        db.session.add(vuln)

            db.session.commit()

            # ── Mark as Completed ─────────────────────────────────────────
            scan.status = "Completed"
            scan.finished_at = cairo_now()
            db.session.commit()
            logger.info("Scan id=%d completed successfully.", scan_id)

        except Exception as exc:  # noqa: BLE001 — catch-all for worker robustness
            db.session.rollback()
            scan.status = "Failed"
            scan.error_message = str(exc)
            scan.finished_at = cairo_now()
            db.session.commit()
            logger.exception("Scan id=%d failed: %s", scan_id, exc)


def scanner_worker(flask_app) -> None:
    """
    Infinite polling loop that picks up Pending scans and processes them
    one at a time.  Runs as a daemon thread started from app.py.
    """
    logger.info("Scanner worker started (polling every %ds).", POLL_INTERVAL)
    while True:
        try:
            with flask_app.app_context():
                # Fetch the oldest Pending scan (FIFO queue)
                pending = (
                    Scan.query.filter_by(status="Pending")
                    .order_by(Scan.created_at.asc())
                    .first()
                )
                scan_id = pending.id if pending else None

            if scan_id is not None:
                logger.info("Found pending scan id=%d — processing.", scan_id)
                process_scan(scan_id, flask_app)
            else:
                # Nothing to do — sleep before polling again
                time.sleep(POLL_INTERVAL)

        except Exception as exc:  # noqa: BLE001 — keep the worker alive
            logger.exception("Unexpected error in scanner_worker: %s", exc)
            time.sleep(POLL_INTERVAL)


def start_background_scanner(flask_app) -> threading.Thread:
    """
    Start *scanner_worker* as a daemon thread.

    Because it is a daemon, Python will not wait for it when the main
    process exits — perfectly fine for a dev/university project.
    """
    thread = threading.Thread(
        target=scanner_worker,
        args=(flask_app,),
        name="ScannerWorker",
        daemon=True,
    )
    thread.start()
    logger.info("Background scanner thread started (thread id=%d).", thread.ident)
    return thread


# ── Diff helper ───────────────────────────────────────────────────────────────

def diff_scans(scan_id_a: int, scan_id_b: int, flask_app) -> dict:
    """
    Compare two scans (A = older, B = newer) for the *same* host and
    return a dictionary describing what changed.

    Return format:
    {
      "scan_a": <Scan>,
      "scan_b": <Scan>,
      "new_ports":     [{"port": 80, "protocol": "tcp", "service_name": "http", …}],
      "closed_ports":  [{"port": 23, "protocol": "tcp", "service_name": "telnet", …}],
      "changed_services": [
          {"port": 22, "protocol": "tcp",
           "old_version": "OpenSSH 7.4", "new_version": "OpenSSH 8.2p1"},
          …
      ]
    }
    """
    with flask_app.app_context():
        scan_a = Scan.query.get(scan_id_a)
        scan_b = Scan.query.get(scan_id_b)

        if not scan_a or not scan_b:
            raise ValueError("One or both Scan IDs not found.")

        # Build port → service_key maps for each scan
        def port_map(scan: Scan) -> dict:
            """Map (protocol, port) → Service for a scan."""
            return {
                (svc.protocol, svc.port): svc
                for svc in scan.services
                if svc.state == "open"
            }

        ports_a = port_map(scan_a)
        ports_b = port_map(scan_b)

        keys_a = set(ports_a.keys())
        keys_b = set(ports_b.keys())

        # Ports in B but not in A → newly opened
        new_ports = [
            _service_to_dict(ports_b[k]) for k in (keys_b - keys_a)
        ]

        # Ports in A but not in B → closed / disappeared
        closed_ports = [
            _service_to_dict(ports_a[k]) for k in (keys_a - keys_b)
        ]

        # Ports in both scans — check for version changes
        changed_services = []
        for key in keys_a & keys_b:
            svc_a = ports_a[key]
            svc_b = ports_b[key]
            if svc_a.service_key != svc_b.service_key:
                changed_services.append(
                    {
                        "port": key[1],
                        "protocol": key[0],
                        "old_version": svc_a.service_key,
                        "new_version": svc_b.service_key,
                    }
                )

        return {
            "scan_a": scan_a,
            "scan_b": scan_b,
            "new_ports": sorted(new_ports, key=lambda s: s["port"]),
            "closed_ports": sorted(closed_ports, key=lambda s: s["port"]),
            "changed_services": sorted(changed_services, key=lambda s: s["port"]),
        }


def _service_to_dict(svc: Service) -> dict:
    """Convert a Service ORM object to a plain dict (safe after session close)."""
    return {
        "port": svc.port,
        "protocol": svc.protocol,
        "state": svc.state,
        "service_name": svc.service_name,
        "product": svc.product,
        "version": svc.version,
    }
