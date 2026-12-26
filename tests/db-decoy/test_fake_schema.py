import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "db-decoy"))

from fake_schema import FakeSchemaEngine


class TestShowDatabases:
    def test_returns_all_databases(self):
        engine = FakeSchemaEngine()
        cols, rows = engine.show_databases()
        assert cols == ["Database"]
        names = [r[0] for r in rows]
        assert "production" in names
        assert "staging" in names
        assert "analytics" in names


class TestShowTables:
    def test_default_database(self):
        engine = FakeSchemaEngine()
        cols, rows = engine.show_tables()
        table_names = [r[0] for r in rows]
        assert "users" in table_names
        assert "api_keys" in table_names

    def test_explicit_database(self):
        engine = FakeSchemaEngine()
        cols, rows = engine.show_tables("analytics")
        table_names = [r[0] for r in rows]
        assert "events" in table_names

    def test_nonexistent_database(self):
        engine = FakeSchemaEngine()
        cols, rows = engine.show_tables("missing")
        assert rows == []


class TestDescribeTable:
    def test_describe_users(self):
        engine = FakeSchemaEngine()
        result, err = engine.describe_table("users")
        assert err is None
        cols, rows = result
        field_names = [r[0] for r in rows]
        assert "id" in field_names
        assert "email" in field_names

    def test_describe_nonexistent(self):
        engine = FakeSchemaEngine()
        result, err = engine.describe_table("nonexistent")
        assert result is None
        assert "doesn't exist" in err


class TestSelectFrom:
    def test_select_users(self):
        engine = FakeSchemaEngine()
        result, err = engine.select_from("users")
        assert err is None
        cols, rows = result
        assert "email" in cols
        assert len(rows) > 0

    def test_select_empty_table(self):
        engine = FakeSchemaEngine()
        result, err = engine.select_from("sessions")
        assert err is None
        cols, rows = result
        assert rows == []


class TestUseDatabase:
    def test_switch_database(self):
        engine = FakeSchemaEngine()
        ok, msg = engine.use_database("staging")
        assert ok is True
        cols, rows = engine.show_tables()
        table_names = [r[0] for r in rows]
        assert "users" in table_names

    def test_switch_nonexistent(self):
        engine = FakeSchemaEngine()
        ok, msg = engine.use_database("missing")
        assert ok is False


class TestExecuteQuery:
    def test_show_databases(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("SHOW DATABASES")
        assert err is None
        assert len(result[1]) > 0

    def test_show_tables(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("SHOW TABLES")
        assert err is None

    def test_select_version(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("SELECT VERSION()")
        assert err is None
        assert "8.0.36" in result[1][0][0]

    def test_select_current_user(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("SELECT CURRENT_USER()", "testuser")
        assert err is None
        assert "testuser" in result[1][0][0]

    def test_select_from_table(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("SELECT * FROM users")
        assert err is None
        assert len(result[1]) > 0

    def test_describe_table(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("DESCRIBE users")
        assert err is None

    def test_use_database(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("USE staging")
        assert err is None
        assert engine.current_db == "staging"

    def test_set_passthrough(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("SET NAMES utf8")
        assert err is None

    def test_insert(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("INSERT INTO users VALUES (99, 'x@x.io', 'X', '2025-01-01', 'admin')")
        assert err is None

    def test_drop_denied(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("DROP TABLE users")
        assert err is not None
        assert "Access denied" in err

    def test_syntax_error(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("FOOBAR NONSENSE")
        assert err is not None

    def test_select_database(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("SELECT DATABASE()")
        assert err is None

    def test_show_tables_from(self):
        engine = FakeSchemaEngine()
        result, err = engine.execute_query("SHOW TABLES FROM analytics")
        assert err is None
        table_names = [r[0] for r in result[1]]
        assert "events" in table_names


class TestPgSpecific:
    def test_pg_list_databases(self):
        engine = FakeSchemaEngine()
        cols, rows = engine.pg_list_databases()
        assert "Name" in cols
        names = [r[0] for r in rows]
        assert "production" in names

    def test_pg_describe_table(self):
        engine = FakeSchemaEngine()
        result, err = engine.pg_describe_table("users")
        assert err is None
        cols, rows = result
        col_names = [r[0] for r in rows]
        assert "id" in col_names
