from contextlib import closing, contextmanager
from email.headerregistry import Address
import json
import logging
import sqlite3
from uuid import uuid4


NO_MAIL = {"enabled": False, "revision": 0, "to": [], "cc": [], "bcc": []}
FAILURES = 3
RECOVERY = 2
CADENCE_SECONDS = 15
HISTORY_SECONDS = 7 * 86400


def validate_settings(document):
    if document is None:
        return NO_MAIL
    revision = document.get("revision")
    if (type(document.get("enabled")) is not bool or not isinstance(revision, int)
            or isinstance(revision, bool) or not 0 <= revision < 2 ** 53):
        raise ValueError("Invalid alert settings.")
    settings = {"enabled": document["enabled"], "revision": document["revision"]}
    seen = set()
    for name in ("to", "cc", "bcc"):
        addresses = document.get(name)
        if not isinstance(addresses, list):
            raise ValueError("Invalid recipient list.")
        for address in addresses:
            if (not isinstance(address, str) or not address.isascii() or len(address) > 320
                    or any(ord(char) <= 32 or ord(char) == 127 for char in address)):
                raise ValueError("Invalid recipient address.")
            parsed = Address(addr_spec=address)
            key = address.lower()
            if not parsed.username or "." not in parsed.domain or key in seen:
                raise ValueError("Invalid or duplicate recipient address.")
            seen.add(key)
        settings[name] = addresses
    if len(seen) > 50 or (settings["enabled"] and not settings["to"]):
        raise ValueError("Invalid number of recipients.")
    return settings


def addresses(settings):
    return settings["to"] + settings["cc"] + settings["bcc"]


@contextmanager
def connect(path):
    with closing(sqlite3.connect(path, timeout=3)) as db, db:
        db.row_factory = sqlite3.Row
        yield db


def initialize(path):
    with connect(path) as db:
        db.executescript("""
          CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY, value TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS checks (
            key TEXT PRIMARY KEY, failures INTEGER NOT NULL, successes INTEGER NOT NULL,
            since REAL, checked_at REAL NOT NULL, incident TEXT
          );
          CREATE TABLE IF NOT EXISTS incidents (
            id TEXT PRIMARY KEY, key TEXT NOT NULL, alert TEXT NOT NULL, since REAL NOT NULL,
            closed REAL, next_attempt REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
            accepted TEXT NOT NULL DEFAULT '[]', rejected TEXT NOT NULL DEFAULT '[]',
            delivered INTEGER NOT NULL DEFAULT 0
          );
        """)


def current_settings(db):
    row = db.execute("SELECT value FROM settings WHERE id=1").fetchone()
    return json.loads(row["value"]) if row else NO_MAIL


def record(path, observations, fresh_settings, now):
    with connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        if fresh_settings is not None and fresh_settings != current_settings(db):
            db.execute("INSERT OR REPLACE INTO settings VALUES (1, ?)", (json.dumps(fresh_settings),))
            logging.info("Applied alert settings revision %s (delivery %s)",
                         fresh_settings["revision"], "enabled" if fresh_settings["enabled"] else "disabled")

        for key, (health, alert) in observations.items():
            prior = db.execute("SELECT * FROM checks WHERE key=?", (key,)).fetchone()
            failures = successes = 0
            since = None
            incident = prior["incident"] if prior else None
            consecutive = prior and now - 2 * CADENCE_SECONDS <= prior["checked_at"] <= now
            if health is True:
                successes = min(RECOVERY, prior["successes"] + 1) if consecutive else 1
                if incident and successes == RECOVERY:
                    db.execute("UPDATE incidents SET closed=? WHERE id=?", (now, incident))
                    logging.info("Closed incident %s for %s", incident, key)
                    incident = None
            elif health is False:
                failures = min(FAILURES, prior["failures"] + 1) if consecutive else 1
                since = (prior["since"] if consecutive else None) or now
                if failures == FAILURES and incident is None:
                    incident = uuid4().hex
                    db.execute(
                        "INSERT INTO incidents(id,key,alert,since,next_attempt) VALUES (?,?,?,?,?)",
                        (incident, key, json.dumps(alert), since, now),
                    )
                    logging.warning("Opened incident %s for %s: %s", incident, key, alert["error"])
            db.execute("INSERT OR REPLACE INTO checks VALUES (?,?,?,?,?,?)",
                       (key, failures, successes, since, now, incident))
        db.execute("DELETE FROM incidents WHERE closed < ?", (now - HISTORY_SECONDS,))


def next_delivery(path, now):
    with connect(path) as db:
        settings = current_settings(db)
        if not settings["enabled"]:
            return None
        row = db.execute("""
            SELECT i.* FROM incidents i JOIN checks c ON c.incident=i.id
            WHERE i.closed IS NULL AND i.delivered=0 AND i.next_attempt <= ?
              AND c.failures >= ? AND c.checked_at >= ?
            ORDER BY i.next_attempt, i.since LIMIT 1
        """, (now, FAILURES, now - 2 * CADENCE_SECONDS)).fetchone()
    if row is None:
        return None
    incident = dict(row)
    for field in ("alert", "accepted", "rejected"):
        incident[field] = json.loads(incident[field])
    remaining = [address for address in addresses(settings)
                 if address not in incident["accepted"] and address not in incident["rejected"]]
    return settings, incident, remaining


def finish_delivery(path, settings, incident, delivery, now):
    accepted = set(incident["accepted"]) | delivery.accepted
    rejected = set(incident["rejected"]) | delivery.rejected
    outstanding = set(addresses(settings)) - accepted - rejected
    attempts = incident["attempts"] + 1
    due = now + min(300, 15 * (2 ** min(attempts - 1, 5)))
    with connect(path) as db:
        db.execute("""
            UPDATE incidents SET accepted=?, rejected=?, delivered=?, attempts=?, next_attempt=? WHERE id=?
        """, (json.dumps(sorted(accepted)), json.dumps(sorted(rejected)), not outstanding,
              attempts, due, incident["id"]))
    if outstanding:
        logging.warning("Alert %s waiting for SMTP retry (%s)", incident["id"], delivery.error)
    else:
        logging.info("Alert %s finished: %d accepted, %d permanently rejected",
                     incident["id"], len(accepted), len(rejected))
