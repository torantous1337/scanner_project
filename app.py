"""
app.py
------
Flask application for the Network Vulnerability Scanner dashboard.

Routes
------
GET  /                    → Dashboard (severity pie chart)
GET  /scan                → New-scan form
POST /scan                → Submit a new scan (creates Scan row with status=Pending)
GET  /reports             → List of all scans with links to details
GET  /reports/<scan_id>   → Detailed view of a single scan
GET  /diff                → Diff-selection form
POST /diff                → Show diff between two scans
GET  /api/severity-stats  → JSON used by Chart.js on the dashboard

The background scanner worker is started once when the app is initialised
so Nmap never blocks the Flask request/response cycle.
"""

import logging

from flask import Flask, jsonify, redirect, render_template, request, url_for

from models import CAIRO_TZ, Host, Scan, Service, Vulnerability, cairo_now, db
from scanner import diff_scans, start_background_scanner

# ── Application factory ───────────────────────────────────────────────────────
logger = logging.getLogger(__name__)


def create_app(test_config: dict | None = None) -> Flask:
    """
    Create and configure the Flask application.

    *test_config* can override settings for unit testing (e.g. use an
    in-memory SQLite database).
    """
    app = Flask(__name__, template_folder="templates")

    # ── Default configuration ─────────────────────────────────────────────
    app.config.setdefault("SECRET_KEY", "change-me-in-production")
    app.config.setdefault("SQLALCHEMY_DATABASE_URI", "sqlite:///scanner.db")
    app.config.setdefault("SQLALCHEMY_TRACK_MODIFICATIONS", False)
    # Disable the background scanner during testing so tests don't need Nmap
    app.config.setdefault("START_SCANNER", True)

    if test_config:
        app.config.update(test_config)

    # ── Initialise extensions ─────────────────────────────────────────────
    db.init_app(app)

    with app.app_context():
        db.create_all()  # Create tables if they don't exist

    # ── Start background scanner thread ───────────────────────────────────
    if app.config["START_SCANNER"]:
        start_background_scanner(app)

    # ── Register routes ───────────────────────────────────────────────────
    _register_routes(app)

    return app


# ── Route registration ────────────────────────────────────────────────────────

def _register_routes(app: Flask) -> None:

    # ── Dashboard ─────────────────────────────────────────────────────────
    @app.route("/")
    def dashboard():
        """
        Main dashboard page.

        Passes summary statistics to the template so Chart.js can render
        the vulnerability severity pie chart on page load.
        """
        total_scans = Scan.query.count()
        completed_scans = Scan.query.filter_by(status="Completed").count()
        total_hosts = Host.query.count()
        total_vulns = Vulnerability.query.count()

        # Recent scans (latest 5) to show on the dashboard
        recent_scans = (
            Scan.query.order_by(Scan.created_at.desc()).limit(5).all()
        )

        return render_template(
            "dashboard.html",
            total_scans=total_scans,
            completed_scans=completed_scans,
            total_hosts=total_hosts,
            total_vulns=total_vulns,
            recent_scans=recent_scans,
        )

    # ── API: severity statistics (used by Chart.js) ───────────────────────
    @app.route("/api/severity-stats")
    def api_severity_stats():
        """
        Return a JSON object with vulnerability counts grouped by severity.
        Used by the Chart.js pie chart on the dashboard.

        Example response:
            {"CRITICAL": 3, "HIGH": 12, "MEDIUM": 25, "LOW": 8, "UNKNOWN": 1}
        """
        severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
        counts = {}
        for sev in severities:
            counts[sev] = Vulnerability.query.filter_by(severity=sev).count()
        return jsonify(counts)

    # ── New scan ──────────────────────────────────────────────────────────
    @app.route("/scan", methods=["GET", "POST"])
    def new_scan():
        """
        GET:  Display the scan-submission form.
        POST: Validate input, create or reuse a Host row, create a Scan
              row with status='Pending', then redirect to the reports page.
        """
        error = None

        if request.method == "POST":
            ip_address = request.form.get("ip_address", "").strip()
            scan_args = request.form.get("scan_args", "-sV").strip()

            # Basic validation — a real app would also validate the IP format
            if not ip_address:
                error = "IP address is required."
            else:
                # Find or create the Host row
                host = Host.query.filter_by(ip_address=ip_address).first()
                if host is None:
                    host = Host(ip_address=ip_address)
                    db.session.add(host)
                    db.session.flush()  # get host.id

                # Create the Scan row (status defaults to 'Pending')
                scan = Scan(
                    host_id=host.id,
                    scan_args=scan_args,
                )
                db.session.add(scan)
                db.session.commit()

                logger.info(
                    "New scan queued: id=%d target=%s args=%s",
                    scan.id,
                    ip_address,
                    scan_args,
                )
                return redirect(url_for("reports"))

        return render_template("scan.html", error=error)

    # ── Reports list ──────────────────────────────────────────────────────
    @app.route("/reports")
    def reports():
        """
        List all scans (newest first) with their status and host IP.
        """
        all_scans = Scan.query.order_by(Scan.created_at.desc()).all()
        return render_template("reports.html", scans=all_scans)

    # ── Single scan detail ────────────────────────────────────────────────
    @app.route("/reports/<int:scan_id>")
    def scan_detail(scan_id: int):
        """
        Show the full results of a completed scan: open ports, services,
        and associated CVEs.
        """
        scan = Scan.query.get_or_404(scan_id)
        return render_template("scan_detail.html", scan=scan)

    # ── Scan diff ─────────────────────────────────────────────────────────
    @app.route("/diff", methods=["GET", "POST"])
    def diff_view():
        """
        GET:  Show a form to select two scans for the same host to compare.
        POST: Run the diff and display results.
        """
        hosts = Host.query.order_by(Host.ip_address).all()
        diff_result = None
        error = None

        if request.method == "POST":
            try:
                scan_id_a = int(request.form.get("scan_id_a", 0))
                scan_id_b = int(request.form.get("scan_id_b", 0))

                if scan_id_a == scan_id_b:
                    error = "Please select two *different* scans to compare."
                else:
                    # diff_scans returns plain dicts — safe to pass to template
                    diff_result = diff_scans(scan_id_a, scan_id_b, app)
            except ValueError as exc:
                error = str(exc)
            except Exception as exc:  # noqa: BLE001
                error = f"Unexpected error during diff: {exc}"

        # Build per-host scan list for the dropdowns (completed scans only)
        host_scans: dict[int, list[Scan]] = {}
        for host in hosts:
            completed = (
                host.scans.filter_by(status="Completed")
                .order_by(Scan.created_at.desc())
                .all()
            )
            if completed:
                host_scans[host.id] = completed

        return render_template(
            "diff.html",
            hosts=hosts,
            host_scans=host_scans,
            diff_result=diff_result,
            error=error,
        )


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # Build and run the app when executed directly:  python app.py
    # For Flask CLI use:  flask --app app:create_app run
    _app = create_app()
    _app.run(host="0.0.0.0", port=5000, debug=False)
