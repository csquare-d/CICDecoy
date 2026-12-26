import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "db-decoy"))

from fake_schema import classify_severity


class TestSeverityClassification:
    def test_drop_is_critical(self):
        assert classify_severity("DROP TABLE users") == "critical"

    def test_truncate_is_critical(self):
        assert classify_severity("TRUNCATE TABLE sessions") == "critical"

    def test_insert_is_high(self):
        assert classify_severity("INSERT INTO users VALUES (1, 'x')") == "high"

    def test_update_is_high(self):
        assert classify_severity("UPDATE users SET role='admin' WHERE id=1") == "high"

    def test_delete_is_high(self):
        assert classify_severity("DELETE FROM sessions WHERE id=1") == "high"

    def test_select_sensitive_table_is_high(self):
        assert classify_severity("SELECT * FROM users") == "high"
        assert classify_severity("SELECT * FROM credentials") == "high"
        assert classify_severity("SELECT * FROM api_keys") == "high"
        assert classify_severity("SELECT * FROM secrets") == "high"
        assert classify_severity("SELECT * FROM passwords") == "high"

    def test_select_system_schema_is_medium(self):
        assert classify_severity("SELECT * FROM information_schema.tables") == "medium"
        assert classify_severity("SELECT * FROM pg_catalog.pg_tables") == "medium"

    def test_select_normal_is_info(self):
        assert classify_severity("SELECT * FROM events") == "info"

    def test_show_is_info(self):
        assert classify_severity("SHOW DATABASES") == "info"
        assert classify_severity("SHOW TABLES") == "info"

    def test_describe_is_info(self):
        assert classify_severity("DESCRIBE users") == "info"

    def test_use_is_info(self):
        assert classify_severity("USE production") == "info"

    def test_set_is_info(self):
        assert classify_severity("SET NAMES utf8") == "info"

    def test_case_insensitive(self):
        assert classify_severity("drop table foo") == "critical"
        assert classify_severity("select * from USERS") == "high"

    def test_unknown_query(self):
        assert classify_severity("GRANT ALL ON *.* TO 'root'") == "info"
