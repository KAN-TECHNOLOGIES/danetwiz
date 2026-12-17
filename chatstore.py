"""Saved chat conversations and UI preferences, stored in DANET's SQLite file."""
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime

THEMES = ("gold", "emerald", "ocean", "violet", "crimson", "mono")
DEFAULTS = {"theme": "gold", "voice": "off", "text": "medium"}
CHOICES = {"theme": THEMES, "voice": ("off", "on"), "text": ("small", "medium", "large")}


def _run(path, sql, args=()):
    with closing(sqlite3.connect(path, timeout=20)) as db, db:
        db.executescript(
            "CREATE TABLE IF NOT EXISTS conversations (id TEXT PRIMARY KEY, owner TEXT, title TEXT, updated TEXT);"
            "CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id TEXT, role TEXT, content TEXT);"
            "CREATE TABLE IF NOT EXISTS ui_prefs (name TEXT PRIMARY KEY, value TEXT);"
        )
        return db.execute(sql, args).fetchall()


def _now():
    return datetime.now().astimezone().isoformat()


def owns(path, owner, cid):
    return bool(_run(path, "SELECT 1 FROM conversations WHERE id=? AND owner=?", (str(cid), owner)))


def ensure(path, owner, cid=None):
    if cid and owns(path, owner, cid):
        return str(cid)
    cid = uuid.uuid4().hex
    _run(path, "INSERT INTO conversations VALUES(?,?,?,?)", (cid, owner, "New conversation", _now()))
    return cid


def add(path, cid, role, content):
    content = str(content)
    _run(path, "INSERT INTO messages(conversation_id,role,content) VALUES(?,?,?)", (cid, role, content))
    _run(path, "UPDATE conversations SET updated=? WHERE id=?", (_now(), cid))
    if role == "user":
        title = " ".join(content.split())[:48]
        _run(path, "UPDATE conversations SET title=? WHERE id=? AND title='New conversation'", (title, cid))


def history(path, cid, limit=-1):
    rows = _run(path, "SELECT role,content FROM messages WHERE conversation_id=? ORDER BY id DESC LIMIT ?", (cid, limit))
    return [{"role": r, "content": c} for r, c in reversed(rows)]


def listing(path, owner):
    rows = _run(path, "SELECT id,title FROM conversations WHERE owner=? ORDER BY updated DESC", (owner,))
    return [{"id": i, "title": t} for i, t in rows]


def delete(path, owner, cid):
    if owns(path, owner, cid):
        _run(path, "DELETE FROM messages WHERE conversation_id=?", (cid,))
        _run(path, "DELETE FROM conversations WHERE id=?", (cid,))


def prefs(path):
    saved = dict(_run(path, "SELECT name,value FROM ui_prefs"))
    return {k: saved[k] if saved.get(k) in CHOICES[k] else v for k, v in DEFAULTS.items()}


def save_prefs(path, data):
    for name, value in data.items():
        if value in CHOICES.get(name, ()):
            _run(path, "INSERT OR REPLACE INTO ui_prefs VALUES(?,?)", (name, value))
