"""
models.py
---------
Database schema for the Network Vulnerability Scanner project.

Tables
------
Hosts           – One row per unique IP address ever scanned.
Scans           – One scan job per row; references a Host.
Services        – Open ports/services discovered during a scan.
Vulnerabilities – CVE records linked to a specific Service row.
VulnerabilityCache – Cache of CVE API responses keyed by
                     "<service_name> <version>" to avoid rate-limits.

All stored timestamps use the Africa/Cairo timezone so that reports
shown to Egyptian users are in local time from the very first DB write.
"""

from datetime import datetime

import pytz
from flask_sqlalchemy import SQLAlchemy

# ── SQLAlchemy instance (imported by app.py and scanner.py) ──────────────────
db = SQLAlchemy()

# Egypt / Cairo is UTC+2 (UTC+3 during daylight saving time).
CAIRO_TZ = pytz.timezone("Africa/Cairo")


def cairo_now() -> datetime:
    """Return the current time as a *timezone-aware* Cairo datetime."""
    return datetime.now(CAIRO_TZ)


# ── Helper: store timezone-aware Cairo datetimes ─────────────────────────────
class CairoDateTime(db.TypeDecorator):
    """
    A SQLAlchemy column type that stores datetimes as UTC in SQLite but
    reads them back as Cairo-aware objects automatically.
    """

    impl = db.DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        """Convert Cairo-aware dt → UTC naive before storing."""
        if value is None:
            return None
        if value.tzinfo is None:
            # Assume Cairo if no tzinfo provided
            value = CAIRO_TZ.localize(value)
        return value.astimezone(pytz.utc).replace(tzinfo=None)

    def process_result_value(self, value, dialect):
        """Convert UTC naive dt → Cairo-aware on retrieval."""
        if value is None:
            return None
        utc_dt = pytz.utc.localize(value)
        return utc_dt.astimezone(CAIRO_TZ)


# ── Table 1: Hosts ────────────────────────────────────────────────────────────
class Host(db.Model):
    """
    Represents a network host (device) identified by its IP address.
    All scans for the same IP are linked back to one Host row, making
    historical comparison (the "diff" feature) straightforward.
    """

    __tablename__ = "hosts"

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False, index=True)
    mac_address = db.Column(db.String(17), nullable=True)  # e.g. "AA:BB:CC:DD:EE:FF"
    os_info = db.Column(db.String(256), nullable=True)      # Best-guess OS string from Nmap
    created_at = db.Column(CairoDateTime, default=cairo_now)

    # One host → many scans
    scans = db.relationship("Scan", back_populates="host", lazy="dynamic")

    def __repr__(self):
        return f"<Host {self.ip_address}>"


# ── Table 2: Scans ────────────────────────────────────────────────────────────
class Scan(db.Model):
    """
    Represents a single Nmap scan job.
    The background worker (scanner.py) polls for rows with status='Pending'
    and updates the status as it progresses.

    Status lifecycle: Pending → Running → Completed | Failed
    """

    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)

    # FK back to the host that was scanned
    host_id = db.Column(db.Integer, db.ForeignKey("hosts.id"), nullable=False, index=True)

    # Nmap arguments used for this scan (e.g. "-sV -O --script vuln")
    scan_args = db.Column(db.String(256), nullable=True, default="-sV")

    # Timestamps in Africa/Cairo timezone (stored as UTC, surfaced as Cairo)
    created_at = db.Column(CairoDateTime, default=cairo_now)
    started_at = db.Column(CairoDateTime, nullable=True)
    finished_at = db.Column(CairoDateTime, nullable=True)

    # One of: 'Pending', 'Running', 'Completed', 'Failed'
    status = db.Column(db.String(20), nullable=False, default="Pending")

    # Optional human-readable error message when status='Failed'
    error_message = db.Column(db.Text, nullable=True)

    # Relationships
    host = db.relationship("Host", back_populates="scans")
    services = db.relationship("Service", back_populates="scan", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Scan id={self.id} host={self.host.ip_address} status={self.status}>"


# ── Table 3: Services ─────────────────────────────────────────────────────────
class Service(db.Model):
    """
    A single open port / running service discovered during a scan.
    One Scan can yield many Service rows (one per open port).
    """

    __tablename__ = "services"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False, index=True)

    port = db.Column(db.Integer, nullable=False)               # e.g. 22
    protocol = db.Column(db.String(10), nullable=False)        # 'tcp' or 'udp'
    state = db.Column(db.String(20), nullable=False)           # 'open', 'filtered', …
    service_name = db.Column(db.String(64), nullable=True)     # e.g. 'ssh'
    product = db.Column(db.String(128), nullable=True)         # e.g. 'OpenSSH'
    version = db.Column(db.String(64), nullable=True)          # e.g. '8.2p1'
    extra_info = db.Column(db.String(256), nullable=True)      # Extra Nmap service banner info

    # Relationships
    scan = db.relationship("Scan", back_populates="services")
    vulnerabilities = db.relationship(
        "Vulnerability", back_populates="service", cascade="all, delete-orphan"
    )

    @property
    def service_key(self) -> str:
        """
        Canonical string used as the cache lookup key.
        Example: "OpenSSH 8.2p1"
        """
        parts = [p for p in (self.product, self.version) if p]
        return " ".join(parts) if parts else (self.service_name or "unknown")

    def __repr__(self):
        return f"<Service {self.protocol}/{self.port} {self.service_key}>"


# ── Table 4: Vulnerabilities ──────────────────────────────────────────────────
class Vulnerability(db.Model):
    """
    A CVE record associated with a specific Service row.
    Populated by scanner.py after querying the NVD CVE API
    (or pulling from VulnerabilityCache).
    """

    __tablename__ = "vulnerabilities"

    id = db.Column(db.Integer, primary_key=True)
    service_id = db.Column(
        db.Integer, db.ForeignKey("services.id"), nullable=False, index=True
    )

    cve_id = db.Column(db.String(32), nullable=False)          # e.g. 'CVE-2021-28041'
    severity = db.Column(db.String(16), nullable=True)         # 'CRITICAL','HIGH','MEDIUM','LOW'
    cvss_score = db.Column(db.Float, nullable=True)            # 0.0 – 10.0
    description = db.Column(db.Text, nullable=True)

    # Relationship back to parent service
    service = db.relationship("Service", back_populates="vulnerabilities")

    def __repr__(self):
        return f"<Vulnerability {self.cve_id} score={self.cvss_score}>"


# ── Table 5: VulnerabilityCache ───────────────────────────────────────────────
class VulnerabilityCache(db.Model):
    """
    Caches the raw CVE API response for a given service key
    (e.g. "OpenSSH 8.2p1") so we only hit the external API once per
    unique service string.  This prevents IP bans due to excessive requests.
    """

    __tablename__ = "vulnerability_cache"

    id = db.Column(db.Integer, primary_key=True)

    # The lookup key — same value as Service.service_key
    service_key = db.Column(db.String(256), unique=True, nullable=False, index=True)

    # Raw JSON response stored as text (parsed at read time)
    cve_json = db.Column(db.Text, nullable=False)

    # When the cache entry was created — useful for deciding when to refresh
    cached_at = db.Column(CairoDateTime, default=cairo_now)

    def __repr__(self):
        return f"<VulnerabilityCache key='{self.service_key}'>"
