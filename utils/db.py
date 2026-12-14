"""
Lightweight SQLite helper. No ORM — keeps things transparent and easy to debug
for a project of this size.
"""

import sqlite3
from config import Config


def get_connection():
    conn = sqlite3.connect(Config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def query(sql, params=(), fetch="all"):
    """Run a SELECT. fetch = 'all' | 'one'"""
    conn = get_connection()
    try:
        cur = conn.execute(sql, params)
        rows = cur.fetchall() if fetch == "all" else cur.fetchone()
        return rows
    finally:
        conn.close()


def execute(sql, params=()):
    """Run an INSERT/UPDATE/DELETE. Returns lastrowid."""
    conn = get_connection()
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()
