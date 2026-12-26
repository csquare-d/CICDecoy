import os
import sys

PROJECT_ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
sys.path.insert(0, PROJECT_ROOT)
sys.path.insert(0, os.path.join(PROJECT_ROOT, "db-decoy"))

import pytest
from persona_schema import INDUSTRY_SCHEMAS, generate_schema, get_available_industries

from dolos.profile import load_profile

INDUSTRY_TABLE_MAP = {
    "fintech": ["customers", "transactions", "payment_methods", "stripe_events", "compliance_logs"],
    "healthcare": ["patients", "encounters", "lab_results", "medications", "insurance_claims"],
    "defense": ["programs", "clearances", "documents", "access_logs", "cui_markings"],
    "government": ["employees", "policies", "audit_logs", "certificates", "case_files"],
    "tech": ["users", "api_keys", "deployments", "feature_flags", "analytics_events"],
    "critical_infrastructure": ["sensors", "alarms", "control_points", "maintenance_logs", "operator_actions"],
}


class TestAvailableIndustries:
    def test_all_industries_present(self):
        industries = get_available_industries()
        for expected in INDUSTRY_TABLE_MAP:
            assert expected in industries


class TestIndustrySchemas:
    @pytest.mark.parametrize("industry", list(INDUSTRY_TABLE_MAP.keys()))
    def test_schema_has_expected_tables(self, industry):
        schema = INDUSTRY_SCHEMAS[industry]
        primary_db = schema["databases"][0]
        tables = schema["tables"][primary_db]
        for table_name in INDUSTRY_TABLE_MAP[industry]:
            assert table_name in tables, f"Missing table {table_name} in {industry}"

    @pytest.mark.parametrize("industry", list(INDUSTRY_TABLE_MAP.keys()))
    def test_tables_have_columns_and_types(self, industry):
        schema = INDUSTRY_SCHEMAS[industry]
        primary_db = schema["databases"][0]
        for _table_name, table in schema["tables"][primary_db].items():
            assert "columns" in table
            assert "types" in table
            assert len(table["columns"]) == len(table["types"])

    @pytest.mark.parametrize("industry", list(INDUSTRY_TABLE_MAP.keys()))
    def test_tables_have_sample_rows(self, industry):
        schema = INDUSTRY_SCHEMAS[industry]
        primary_db = schema["databases"][0]
        for table_name, table in schema["tables"][primary_db].items():
            assert "rows" in table
            assert len(table["rows"]) >= 2, f"Table {table_name} needs at least 2 sample rows"

    @pytest.mark.parametrize("industry", list(INDUSTRY_TABLE_MAP.keys()))
    def test_row_width_matches_columns(self, industry):
        schema = INDUSTRY_SCHEMAS[industry]
        primary_db = schema["databases"][0]
        for table_name, table in schema["tables"][primary_db].items():
            num_cols = len(table["columns"])
            for i, row in enumerate(table["rows"]):
                assert (
                    len(row) == num_cols
                ), f"{industry}.{table_name} row {i}: expected {num_cols} columns, got {len(row)}"


class TestGenerateSchemaFromProfile:
    def test_fintech_profile(self):
        profile = load_profile("fintech-startup")
        schema = generate_schema(profile)
        primary_db = schema["databases"][0]
        assert "transactions" in schema["tables"][primary_db]
        assert "stripe_events" in schema["tables"][primary_db]

    def test_healthcare_profile(self):
        profile = load_profile("healthcare-org")
        schema = generate_schema(profile)
        primary_db = schema["databases"][0]
        assert "patients" in schema["tables"][primary_db]
        assert "medications" in schema["tables"][primary_db]

    def test_defense_profile(self):
        profile = load_profile("defense-contractor")
        schema = generate_schema(profile)
        primary_db = schema["databases"][0]
        assert "programs" in schema["tables"][primary_db]
        assert "clearances" in schema["tables"][primary_db]

    def test_government_profile(self):
        profile = load_profile("government-agency")
        schema = generate_schema(profile)
        primary_db = schema["databases"][0]
        assert "employees" in schema["tables"][primary_db]
        assert "case_files" in schema["tables"][primary_db]

    def test_cloud_startup_maps_to_tech(self):
        profile = load_profile("cloud-startup")
        schema = generate_schema(profile)
        primary_db = schema["databases"][0]
        assert "api_keys" in schema["tables"][primary_db]
        assert "deployments" in schema["tables"][primary_db]

    def test_critical_infrastructure_profile(self):
        profile = load_profile("critical-infrastructure")
        schema = generate_schema(profile)
        primary_db = schema["databases"][0]
        assert "sensors" in schema["tables"][primary_db]
        assert "control_points" in schema["tables"][primary_db]

    def test_sre_workstation_maps_to_tech(self):
        profile = load_profile("sre-workstation")
        schema = generate_schema(profile)
        primary_db = schema["databases"][0]
        assert "users" in schema["tables"][primary_db]

    def test_schema_has_multiple_databases(self):
        profile = load_profile("fintech-startup")
        schema = generate_schema(profile)
        assert len(schema["databases"]) >= 2

    def test_staging_database_exists(self):
        profile = load_profile("fintech-startup")
        schema = generate_schema(profile)
        assert "staging" in schema["databases"]
        assert "staging" in schema["tables"]
