"""Optional local SQLite user directory. Access only from worker threads."""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import secrets
import sqlite3
import time


def digest(value):
    return sha256(value.encode()).hexdigest()


class Denied(Exception):
    pass


class SQLiteUsers:
    def __init__(self, filename):
        self.path = Path(filename).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS setup (
                id INTEGER PRIMARY KEY CHECK(id=1), initialized INTEGER DEFAULT 0,
                code_hash TEXT, expires INTEGER, failures INTEGER DEFAULT 0, issuer TEXT);
            INSERT OR IGNORE INTO setup(id) VALUES(1);
            CREATE TABLE IF NOT EXISTS web_users (
                cas_user_id TEXT PRIMARY KEY, username TEXT NOT NULL, display_name TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending','active','disabled')),
                is_admin INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
                last_login_at INTEGER);
            CREATE TABLE IF NOT EXISTS web_sessions (
                hash TEXT PRIMARY KEY, ticket_hash TEXT UNIQUE, uid TEXT NOT NULL,
                csrf TEXT NOT NULL, setup_only INTEGER NOT NULL, expires INTEGER NOT NULL,
                last_seen INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS web_audit (
                at INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL);
            """)

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.path, timeout=3)
        db.row_factory = sqlite3.Row
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    def bind(self, issuer):
        with self.db() as db:
            old = db.execute("SELECT issuer FROM setup").fetchone()[0]
            if old and old != issuer:
                raise ValueError("CAS issuer changed. Migrate identities before switching.")
            db.execute("UPDATE setup SET issuer=?", (issuer,))

    def setup_code(self):
        code = secrets.token_urlsafe(24)
        with self.db() as db:
            if db.execute("SELECT initialized FROM setup").fetchone()[0]:
                raise Denied("already initialized")
            db.execute("UPDATE setup SET code_hash=?,expires=?,failures=0",
                       (digest(code), int(time.time()) + 900))
        return code

    def accept(self, identity, ticket, lifetime):
        uid, name, display = identity
        now = int(time.time())
        with self.db() as db:
            db.execute("DELETE FROM web_sessions WHERE expires<=?", (now,))
            db.execute("""INSERT INTO web_users(cas_user_id,username,display_name,status,created_at)
                VALUES(?,?,?,'pending',?) ON CONFLICT(cas_user_id) DO UPDATE SET
                username=excluded.username,display_name=excluded.display_name""", (uid, name, display, now))
            status = db.execute("SELECT status FROM web_users WHERE cas_user_id=?", (uid,)).fetchone()[0]
            first = not db.execute("SELECT initialized FROM setup").fetchone()[0]
            if status == "disabled" or (not first and status != "active"):
                return status, None
            sid = secrets.token_urlsafe(32)
            db.execute("INSERT INTO web_sessions VALUES(?,?,?,?,?,?,?)",
                       (digest(sid), digest(ticket), uid, secrets.token_urlsafe(32), int(first),
                        now + (min(lifetime, 300) if first else lifetime), now))
            if not first:
                db.execute("UPDATE web_users SET last_login_at=? WHERE cas_user_id=?", (now, uid))
            return ("setup" if first else "active"), sid

    def session(self, sid, idle, setup=False):
        now = int(time.time())
        with self.db() as db:
            row = db.execute("""SELECT u.*,s.csrf,s.hash FROM web_sessions s
                JOIN web_users u ON u.cas_user_id=s.uid JOIN setup p ON p.id=1
                WHERE s.hash=? AND s.setup_only=? AND s.expires>? AND s.last_seen>?
                AND ((s.setup_only=1 AND p.initialized=0 AND u.status='pending')
                 OR (s.setup_only=0 AND p.initialized=1 AND u.status='active'))""",
                (digest(sid), int(setup), now, now-idle)).fetchone()
            if not row:
                raise Denied()
            db.execute("UPDATE web_sessions SET last_seen=? WHERE hash=?", (now, row["hash"]))
            return dict(row)

    def initialize(self, user, code):
        now = int(time.time())
        with self.db() as db:
            state = db.execute("SELECT * FROM setup").fetchone()
            if state["initialized"] or not state["code_hash"] or state["expires"] <= now or state["failures"] >= 5:
                return False
            if not db.execute("SELECT 1 FROM web_sessions WHERE hash=? AND uid=? AND setup_only=1 AND expires>?",
                              (user["hash"], user["cas_user_id"], now)).fetchone():
                return False
            if not secrets.compare_digest(state["code_hash"], digest(code)):
                db.execute("UPDATE setup SET failures=failures+1")
                return False
            uid = user["cas_user_id"]
            db.execute("UPDATE setup SET initialized=1,code_hash=NULL,expires=NULL")
            db.execute("UPDATE web_users SET status='active',is_admin=1 WHERE cas_user_id=?", (uid,))
            db.execute("DELETE FROM web_sessions WHERE setup_only=1")
            db.execute("INSERT INTO web_audit VALUES(?,?,?,?)", (now, uid, "initialize", uid))
            return True

    def users(self):
        with self.db() as db:
            return [dict(row) for row in db.execute("SELECT * FROM web_users ORDER BY created_at DESC")]

    def change(self, actor, target, action):
        choices = {"approve": ("active", 0), "admin": ("active", 1), "disable": ("disabled", 0)}
        if action not in choices:
            raise Denied()
        with self.db() as db:
            if not db.execute("""SELECT 1 FROM web_users u JOIN web_sessions s ON s.uid=u.cas_user_id
                    WHERE s.hash=? AND u.cas_user_id=? AND u.status='active' AND u.is_admin=1
                    AND s.setup_only=0 AND s.expires>?""",
                    (actor["hash"], actor["cas_user_id"], int(time.time()))).fetchone():
                raise Denied()
            result = db.execute("UPDATE web_users SET status=?,is_admin=? WHERE cas_user_id=?",
                                (*choices[action], target))
            if not result.rowcount or not db.execute(
                    "SELECT 1 FROM web_users WHERE is_admin=1 AND status='active'").fetchone():
                raise Denied()
            db.execute("DELETE FROM web_sessions WHERE uid=?", (target,))
            db.execute("INSERT INTO web_audit VALUES(?,?,?,?)",
                       (int(time.time()), actor["cas_user_id"], action, target))

    def logout(self, sid):
        with self.db() as db:
            db.execute("DELETE FROM web_sessions WHERE hash=?", (digest(sid),))

    def slo(self, ticket):
        with self.db() as db:
            db.execute("DELETE FROM web_sessions WHERE ticket_hash=?", (digest(ticket),))
