import re

DEFAULT_SCHEMA = {
    "databases": ["production", "staging", "analytics"],
    "tables": {
        "production": {
            "users": {
                "columns": ["id", "email", "name", "created_at", "role"],
                "types": ["int", "varchar(255)", "varchar(128)", "datetime", "varchar(32)"],
                "rows": [
                    [1, "admin@acme.io", "Admin User", "2025-01-01 00:00:00", "admin"],
                    [2, "deploy@acme.io", "Deploy Bot", "2025-03-15 08:30:00", "service"],
                    [3, "dev@acme.io", "Developer", "2025-06-10 14:00:00", "developer"],
                ],
            },
            "api_keys": {
                "columns": ["id", "key_hash", "user_id", "created_at", "scope"],
                "types": ["int", "varchar(255)", "int", "datetime", "varchar(64)"],
                "rows": [
                    [1, "sha256:abc123def456...", 1, "2025-06-01 12:00:00", "read:all"],
                    [2, "sha256:789ghi012jkl...", 2, "2025-07-01 09:00:00", "deploy:prod"],
                ],
            },
            "sessions": {
                "columns": ["id", "user_id", "token", "expires_at"],
                "types": ["int", "int", "varchar(255)", "datetime"],
                "rows": [],
            },
            "credentials": {
                "columns": ["id", "service", "username", "encrypted_password", "updated_at"],
                "types": ["int", "varchar(64)", "varchar(128)", "varchar(512)", "datetime"],
                "rows": [
                    [1, "aws", "deploy-bot", "AES256:encrypted_blob_1...", "2025-08-01 00:00:00"],
                    [2, "gcp", "ci-runner", "AES256:encrypted_blob_2...", "2025-09-15 00:00:00"],
                ],
            },
        },
        "staging": {
            "users": {
                "columns": ["id", "email", "name", "created_at", "role"],
                "types": ["int", "varchar(255)", "varchar(128)", "datetime", "varchar(32)"],
                "rows": [
                    [1, "test@acme.io", "Test User", "2025-04-01 00:00:00", "tester"],
                ],
            },
        },
        "analytics": {
            "events": {
                "columns": ["id", "event_type", "payload", "created_at"],
                "types": ["int", "varchar(64)", "text", "datetime"],
                "rows": [
                    [1, "page_view", '{"url": "/dashboard"}', "2025-10-01 12:00:00"],
                ],
            },
        },
    },
}

SENSITIVE_TABLES = frozenset(
    {
        "users",
        "credentials",
        "secrets",
        "passwords",
        "api_keys",
        "tokens",
        "keys",
        "accounts",
        "auth",
        "permissions",
    }
)

SYSTEM_SCHEMAS = frozenset(
    {
        "information_schema",
        "pg_catalog",
        "mysql",
        "performance_schema",
        "sys",
    }
)


def classify_severity(query_text):
    q = query_text.strip().upper()

    if re.match(r"^(DROP|TRUNCATE)\b", q):
        return "critical"

    if re.match(r"^(INSERT|UPDATE|DELETE)\b", q):
        return "high"

    if re.match(r"^SELECT\b", q):
        lower = query_text.lower()
        for t in SENSITIVE_TABLES:
            if t in lower:
                return "high"
        for s in SYSTEM_SCHEMAS:
            if s in lower:
                return "medium"
        return "info"

    if re.match(r"^(SHOW|DESCRIBE|DESC|EXPLAIN)\b", q):
        return "info"

    if re.match(r"^(USE|SET)\b", q):
        return "info"

    return "info"


class FakeSchemaEngine:
    def __init__(self, schema=None):
        self.schema = schema or DEFAULT_SCHEMA
        self.current_db = self.schema["databases"][0] if self.schema["databases"] else None

    def use_database(self, db_name):
        if db_name in self.schema["databases"]:
            self.current_db = db_name
            return True, "Database changed"
        return False, f"Unknown database '{db_name}'"

    def show_databases(self):
        cols = ["Database"]
        rows = [[db] for db in self.schema["databases"]]
        return cols, rows

    def show_tables(self, db_name=None):
        db = db_name or self.current_db
        if not db or db not in self.schema["tables"]:
            return ["Tables"], []
        cols = [f"Tables_in_{db}"]
        rows = [[t] for t in self.schema["tables"][db]]
        return cols, rows

    def describe_table(self, table_name, db_name=None):
        db = db_name or self.current_db
        if not db or db not in self.schema["tables"]:
            return None, "No database selected"
        tables = self.schema["tables"][db]
        if table_name not in tables:
            return None, f"Table '{table_name}' doesn't exist"
        tbl = tables[table_name]
        cols = ["Field", "Type", "Null", "Key", "Default", "Extra"]
        rows = []
        for i, col in enumerate(tbl["columns"]):
            col_type = tbl["types"][i] if i < len(tbl["types"]) else "varchar(255)"
            key = "PRI" if col == "id" else ""
            extra = "auto_increment" if col == "id" else ""
            rows.append([col, col_type, "YES", key, "NULL", extra])
        return (cols, rows), None

    def select_from(self, table_name, db_name=None):
        db = db_name or self.current_db
        if not db or db not in self.schema["tables"]:
            return None, "No database selected"
        tables = self.schema["tables"][db]
        if table_name not in tables:
            return None, f"Table '{db}.{table_name}' doesn't exist"
        tbl = tables[table_name]
        return (tbl["columns"], tbl["rows"]), None

    def execute_query(self, query, username="root"):
        q = query.strip()
        q_upper = q.upper()

        if q_upper.startswith("SELECT VERSION()"):
            return (["version()"], [["8.0.36-MySQL Community Server"]]), None

        if q_upper.startswith("SELECT CURRENT_USER"):
            return (["current_user()"], [[username + "@localhost"]]), None

        if q_upper.startswith("SELECT DATABASE"):
            return (["database()"], [[self.current_db or "NULL"]]), None

        if q_upper.startswith("SELECT @@VERSION"):
            return (["@@version"], [["8.0.36"]]), None

        if re.match(r"^SHOW\s+DATABASES", q_upper):
            cols, rows = self.show_databases()
            return (cols, rows), None

        if re.match(r"^SHOW\s+TABLES", q_upper):
            m = re.match(r"^SHOW\s+TABLES\s+FROM\s+(\w+)", q_upper)
            db = m.group(1).lower() if m else None
            cols, rows = self.show_tables(db)
            return (cols, rows), None

        if re.match(r"^(DESCRIBE|DESC)\s+", q_upper):
            m = re.match(r"^(?:DESCRIBE|DESC)\s+(\w+)", q, re.IGNORECASE)
            if m:
                return self.describe_table(m.group(1).lower())
            return None, "Syntax error"

        if re.match(r"^USE\s+", q_upper):
            m = re.match(r"^USE\s+(\w+)", q, re.IGNORECASE)
            if m:
                ok, msg = self.use_database(m.group(1).lower())
                if ok:
                    return ([], []), None
                return None, msg
            return None, "Syntax error"

        if re.match(r"^SET\s+", q_upper):
            return ([], []), None

        if re.match(r"^SELECT\b", q_upper):
            m = re.search(r"FROM\s+(\w+)", q, re.IGNORECASE)
            if m:
                return self.select_from(m.group(1).lower())
            return (["?column?"], [["1"]]), None

        if re.match(r"^(INSERT|UPDATE|DELETE)\b", q_upper):
            return ([], []), None

        if re.match(r"^(DROP|TRUNCATE)\b", q_upper):
            return None, "Access denied for user"

        return None, "You have an error in your SQL syntax"

    def pg_list_databases(self):
        cols = ["Name", "Owner", "Encoding"]
        rows = [[db, "postgres", "UTF8"] for db in self.schema["databases"]]
        return cols, rows

    def pg_describe_table(self, table_name, db_name=None):
        db = db_name or self.current_db
        if not db or db not in self.schema["tables"]:
            return None, "No database selected"
        tables = self.schema["tables"][db]
        if table_name not in tables:
            return None, f'relation "{table_name}" does not exist'
        tbl = tables[table_name]
        cols = ["Column", "Type", "Nullable"]
        rows = []
        for i, col in enumerate(tbl["columns"]):
            col_type = tbl["types"][i] if i < len(tbl["types"]) else "character varying"
            rows.append([col, col_type, "yes"])
        return (cols, rows), None
