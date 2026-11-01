"""Migration scripts are split into complete SQL statements, so a ';' inside
a string literal or a trigger body does not cut a statement in half."""
from __future__ import annotations

import sqlite3

from ioc_enricher.web.api.security.account_store import _MIGRATIONS, _statements


def test_semicolon_inside_literal_and_trigger_is_kept() -> None:
    script = """
    CREATE TABLE t (v TEXT DEFAULT 'a;b');
    CREATE TRIGGER trg AFTER INSERT ON t BEGIN
        UPDATE t SET v = 'x;y' WHERE rowid = NEW.rowid;
    END;
    INSERT INTO t DEFAULT VALUES;
    """
    statements = _statements(script)
    assert len(statements) == 3
    conn = sqlite3.connect(":memory:")
    for s in statements:
        conn.execute(s)
    assert conn.execute("SELECT v FROM t").fetchone()[0] == "x;y"


def test_real_migrations_split_cleanly() -> None:
    conn = sqlite3.connect(":memory:")
    for script in _MIGRATIONS:
        for s in _statements(script):
            assert sqlite3.complete_statement(s)
            conn.execute(s)
