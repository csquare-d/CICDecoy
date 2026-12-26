import copy

from dolos.models import DecoyProfile

INDUSTRY_SCHEMAS = {
    "fintech": {
        "databases": ["production", "staging", "analytics"],
        "tables": {
            "production": {
                "customers": {
                    "columns": ["id", "email", "full_name", "kyc_status", "created_at"],
                    "types": ["int", "varchar(255)", "varchar(128)", "varchar(32)", "datetime"],
                    "rows": [
                        [1, "alice.wong@example.com", "Alice Wong", "verified", "2025-03-10 09:00:00"],
                        [2, "bob.santos@example.com", "Bob Santos", "pending", "2025-05-22 14:30:00"],
                        [3, "carol.jin@example.com", "Carol Jin", "verified", "2025-07-01 11:15:00"],
                    ],
                },
                "transactions": {
                    "columns": ["id", "customer_id", "amount_cents", "currency", "status", "created_at"],
                    "types": ["int", "int", "bigint", "varchar(3)", "varchar(32)", "datetime"],
                    "rows": [
                        [1001, 1, 250000, "USD", "completed", "2025-08-15 10:00:00"],
                        [1002, 2, 75050, "USD", "pending", "2025-09-01 16:45:00"],
                        [1003, 1, 120000, "EUR", "completed", "2025-09-10 08:20:00"],
                    ],
                },
                "payment_methods": {
                    "columns": ["id", "customer_id", "type", "last_four", "stripe_pm_id"],
                    "types": ["int", "int", "varchar(16)", "varchar(4)", "varchar(64)"],
                    "rows": [
                        [1, 1, "card", "4242", "pm_1N2abc3DEfGhIjKlMnOp"],
                        [2, 2, "bank_account", "6789", "pm_2P3qrs4TUvWxYzAbCdEf"],
                    ],
                },
                "stripe_events": {
                    "columns": ["id", "event_type", "stripe_id", "payload", "received_at"],
                    "types": ["int", "varchar(64)", "varchar(64)", "text", "datetime"],
                    "rows": [
                        [1, "payment_intent.succeeded", "evt_1abc", '{"amount": 250000}', "2025-08-15 10:01:00"],
                        [2, "charge.refunded", "evt_2def", '{"amount": 5000}', "2025-08-20 12:00:00"],
                    ],
                },
                "compliance_logs": {
                    "columns": ["id", "action", "user_id", "details", "timestamp"],
                    "types": ["int", "varchar(64)", "int", "text", "datetime"],
                    "rows": [
                        [1, "kyc_review", 1, "PCI DSS quarterly review passed", "2025-06-01 00:00:00"],
                        [2, "aml_flag", 2, "Transaction flagged for AML review", "2025-09-02 09:00:00"],
                    ],
                },
            },
            "staging": {
                "customers": {
                    "columns": ["id", "email", "full_name", "kyc_status", "created_at"],
                    "types": ["int", "varchar(255)", "varchar(128)", "varchar(32)", "datetime"],
                    "rows": [
                        [1, "test@paygrid.dev", "Test Customer", "verified", "2025-01-01 00:00:00"],
                    ],
                },
            },
            "analytics": {
                "stripe_events": {
                    "columns": ["id", "event_type", "payload", "created_at"],
                    "types": ["int", "varchar(64)", "text", "datetime"],
                    "rows": [
                        [1, "payment_intent.succeeded", '{"amount": 100}', "2025-10-01 12:00:00"],
                    ],
                },
            },
        },
    },
    "healthcare": {
        "databases": ["clinical", "staging", "audit"],
        "tables": {
            "clinical": {
                "patients": {
                    "columns": ["id", "mrn", "full_name", "dob", "insurance_id", "created_at"],
                    "types": ["int", "varchar(16)", "varchar(128)", "date", "varchar(32)", "datetime"],
                    "rows": [
                        [1, "MRN-100201", "{{patient_name}}", "1985-03-14", "INS-882910", "2024-01-10 08:00:00"],
                        [2, "MRN-100202", "{{patient_name}}", "1972-11-28", "INS-441023", "2024-03-22 10:30:00"],
                        [3, "MRN-100203", "{{patient_name}}", "1998-07-05", "INS-990112", "2024-06-15 14:00:00"],
                    ],
                },
                "encounters": {
                    "columns": ["id", "patient_id", "encounter_type", "provider", "encounter_date", "department"],
                    "types": ["int", "int", "varchar(32)", "varchar(128)", "datetime", "varchar(64)"],
                    "rows": [
                        [1, 1, "outpatient", "Dr. Williams", "2025-08-01 09:00:00", "Internal Medicine"],
                        [2, 2, "inpatient", "Dr. Chen", "2025-08-15 14:00:00", "Cardiology"],
                    ],
                },
                "lab_results": {
                    "columns": ["id", "patient_id", "test_code", "result_value", "unit", "collected_at"],
                    "types": ["int", "int", "varchar(16)", "varchar(32)", "varchar(16)", "datetime"],
                    "rows": [
                        [1, 1, "CBC", "13.5", "g/dL", "2025-08-01 09:30:00"],
                        [2, 2, "BMP", "140", "mEq/L", "2025-08-15 15:00:00"],
                    ],
                },
                "medications": {
                    "columns": ["id", "patient_id", "ndc_code", "drug_name", "dosage", "prescribed_at"],
                    "types": ["int", "int", "varchar(16)", "varchar(128)", "varchar(32)", "datetime"],
                    "rows": [
                        [1, 1, "0069-3150-83", "Lisinopril", "10mg daily", "2025-08-01 10:00:00"],
                        [2, 2, "0003-0893-21", "Metformin", "500mg twice daily", "2025-08-15 16:00:00"],
                    ],
                },
                "insurance_claims": {
                    "columns": ["id", "patient_id", "claim_number", "cpt_code", "amount", "status"],
                    "types": ["int", "int", "varchar(32)", "varchar(8)", "decimal(10,2)", "varchar(16)"],
                    "rows": [
                        [1, 1, "CLM-2025-10001", "99213", "150.00", "submitted"],
                        [2, 2, "CLM-2025-10002", "99223", "450.00", "paid"],
                    ],
                },
            },
            "staging": {
                "patients": {
                    "columns": ["id", "mrn", "full_name", "dob", "insurance_id", "created_at"],
                    "types": ["int", "varchar(16)", "varchar(128)", "date", "varchar(32)", "datetime"],
                    "rows": [
                        [1, "MRN-TEST-01", "Test Patient", "1990-01-01", "INS-TEST-01", "2025-01-01 00:00:00"],
                    ],
                },
            },
            "audit": {
                "phi_access_log": {
                    "columns": ["id", "user_id", "patient_id", "action", "timestamp"],
                    "types": ["int", "varchar(32)", "int", "varchar(32)", "datetime"],
                    "rows": [
                        [1, "bcooper", 1, "view_record", "2025-08-01 09:05:00"],
                    ],
                },
            },
        },
    },
    "defense": {
        "databases": ["programs_db", "staging", "audit"],
        "tables": {
            "programs_db": {
                "programs": {
                    "columns": ["id", "program_name", "contract_number", "classification", "status"],
                    "types": ["int", "varchar(128)", "varchar(32)", "varchar(16)", "varchar(16)"],
                    "rows": [
                        [1, "Project Sentinel", "W911NF-25-C-0042", "CUI", "active"],
                        [2, "Eagle Shield FW", "FA8750-25-C-0118", "CUI//ITAR", "development"],
                    ],
                },
                "clearances": {
                    "columns": ["id", "employee_id", "level", "investigation_date", "expiry_date"],
                    "types": ["int", "int", "varchar(16)", "date", "date"],
                    "rows": [
                        [1, 101, "Secret", "2023-06-15", "2028-06-15"],
                        [2, 102, "Top Secret", "2022-01-10", "2027-01-10"],
                    ],
                },
                "documents": {
                    "columns": ["id", "title", "cui_category", "program_id", "uploaded_by", "uploaded_at"],
                    "types": ["int", "varchar(255)", "varchar(32)", "int", "varchar(32)", "datetime"],
                    "rows": [
                        [1, "Sentinel Architecture Review", "CUI//SP-CTI", 1, "rthompson", "2025-07-01 10:00:00"],
                        [2, "Eagle Shield Firmware Spec v3", "CUI//SP-EXPT", 2, "dkwan", "2025-08-10 14:00:00"],
                    ],
                },
                "access_logs": {
                    "columns": ["id", "user_id", "resource", "action", "timestamp"],
                    "types": ["int", "varchar(32)", "varchar(128)", "varchar(16)", "datetime"],
                    "rows": [
                        [1, "rthompson", "programs/1/docs", "read", "2025-09-01 08:30:00"],
                        [2, "jmorris", "clearances/audit", "export", "2025-09-01 10:00:00"],
                    ],
                },
                "cui_markings": {
                    "columns": ["id", "document_id", "marking", "applied_by", "applied_at"],
                    "types": ["int", "int", "varchar(64)", "varchar(32)", "datetime"],
                    "rows": [
                        [1, 1, "CUI//SP-CTI", "jmorris", "2025-07-01 10:05:00"],
                        [2, 2, "CUI//SP-EXPT", "jmorris", "2025-08-10 14:05:00"],
                    ],
                },
            },
            "staging": {
                "programs": {
                    "columns": ["id", "program_name", "contract_number", "classification", "status"],
                    "types": ["int", "varchar(128)", "varchar(32)", "varchar(16)", "varchar(16)"],
                    "rows": [
                        [1, "Test Program Alpha", "W911NF-00-C-TEST", "CUI", "testing"],
                    ],
                },
            },
            "audit": {
                "access_logs": {
                    "columns": ["id", "user_id", "resource", "action", "timestamp"],
                    "types": ["int", "varchar(32)", "varchar(128)", "varchar(16)", "datetime"],
                    "rows": [
                        [1, "svc-jenkins", "build/sentinel-fw", "trigger", "2025-09-01 02:00:00"],
                    ],
                },
            },
        },
    },
    "government": {
        "databases": ["operations", "staging", "audit"],
        "tables": {
            "operations": {
                "employees": {
                    "columns": ["id", "badge_number", "full_name", "division", "clearance_level", "cac_cn"],
                    "types": ["int", "varchar(16)", "varchar(128)", "varchar(64)", "varchar(16)", "varchar(128)"],
                    "rows": [
                        [
                            1,
                            "BRM-40192",
                            "{{employee_name}}",
                            "IT Operations",
                            "Public Trust",
                            "RICHARDS.MARK.1234567890",
                        ],
                        [2, "BRM-40193", "{{employee_name}}", "Policy Division", "Secret", "TAYLOR.CLAIRE.0987654321"],
                    ],
                },
                "policies": {
                    "columns": ["id", "policy_number", "title", "effective_date", "review_date"],
                    "types": ["int", "varchar(16)", "varchar(255)", "date", "date"],
                    "rows": [
                        [1, "BRM-IT-001", "Acceptable Use Policy", "2025-01-01", "2026-01-01"],
                        [2, "BRM-IT-002", "Incident Response Plan", "2025-03-15", "2026-03-15"],
                    ],
                },
                "audit_logs": {
                    "columns": ["id", "actor", "action", "resource", "timestamp", "source_ip"],
                    "types": ["int", "varchar(128)", "varchar(32)", "varchar(255)", "datetime", "varchar(45)"],
                    "rows": [
                        [1, "RICHARDS.MARK", "login", "sharepoint-intra", "2025-09-01 07:30:00", "10.200.1.50"],
                        [2, "svc-gitlab", "deploy", "boundary-proxy/config", "2025-09-01 03:00:00", "10.200.2.50"],
                    ],
                },
                "certificates": {
                    "columns": ["id", "subject_cn", "issuer", "serial_number", "not_after"],
                    "types": ["int", "varchar(128)", "varchar(128)", "varchar(64)", "datetime"],
                    "rows": [
                        [1, "RICHARDS.MARK.1234567890", "DoD Root CA 3", "0A1B2C3D", "2027-06-15 00:00:00"],
                        [2, "brm.gov", "DigiCert Federal SSP CA", "4E5F6A7B", "2026-12-01 00:00:00"],
                    ],
                },
                "case_files": {
                    "columns": ["id", "case_number", "title", "status", "assigned_to", "opened_at"],
                    "types": ["int", "varchar(16)", "varchar(255)", "varchar(16)", "varchar(32)", "datetime"],
                    "rows": [
                        [1, "BRM-2025-0421", "Resource allocation review Q3", "open", "ctaylor", "2025-07-01 09:00:00"],
                        [
                            2,
                            "BRM-2025-0398",
                            "IT infrastructure modernization",
                            "in_progress",
                            "mrichards",
                            "2025-05-15 10:00:00",
                        ],
                    ],
                },
            },
            "staging": {
                "employees": {
                    "columns": ["id", "badge_number", "full_name", "division", "clearance_level", "cac_cn"],
                    "types": ["int", "varchar(16)", "varchar(128)", "varchar(64)", "varchar(16)", "varchar(128)"],
                    "rows": [
                        [1, "BRM-TEST-01", "Test Employee", "QA Division", "Public Trust", "TEST.USER.0000000000"],
                    ],
                },
            },
            "audit": {
                "audit_logs": {
                    "columns": ["id", "actor", "action", "resource", "timestamp", "source_ip"],
                    "types": ["int", "varchar(128)", "varchar(32)", "varchar(255)", "datetime", "varchar(45)"],
                    "rows": [
                        [1, "svc-gitlab", "pipeline_run", "operations/deploy", "2025-09-01 02:00:00", "10.200.2.50"],
                    ],
                },
            },
        },
    },
    "tech": {
        "databases": ["production", "staging", "analytics"],
        "tables": {
            "production": {
                "users": {
                    "columns": ["id", "email", "username", "role", "created_at"],
                    "types": ["int", "varchar(255)", "varchar(64)", "varchar(32)", "datetime"],
                    "rows": [
                        [1, "admin@nebulabyte.io", "admin", "owner", "2025-01-01 00:00:00"],
                        [2, "ezhang@nebulabyte.io", "ezhang", "engineer", "2025-02-15 09:00:00"],
                        [3, "api-svc@nebulabyte.io", "api-svc", "service", "2025-03-01 10:00:00"],
                    ],
                },
                "api_keys": {
                    "columns": ["id", "user_id", "key_prefix", "scopes", "created_at", "last_used_at"],
                    "types": ["int", "int", "varchar(16)", "varchar(128)", "datetime", "datetime"],
                    "rows": [
                        [1, 1, "nb_live_a1b2", "read,write,admin", "2025-04-01 00:00:00", "2025-09-15 08:30:00"],
                        [2, 3, "nb_live_c3d4", "read,write", "2025-04-15 00:00:00", "2025-09-15 10:00:00"],
                    ],
                },
                "deployments": {
                    "columns": ["id", "service", "version", "environment", "deployed_by", "deployed_at"],
                    "types": ["int", "varchar(64)", "varchar(32)", "varchar(16)", "varchar(64)", "datetime"],
                    "rows": [
                        [1, "api-gateway", "v1.8.2", "production", "svc-argocd", "2025-09-10 03:00:00"],
                        [2, "web-frontend", "v2.3.0", "production", "svc-argocd", "2025-09-12 04:00:00"],
                    ],
                },
                "feature_flags": {
                    "columns": ["id", "flag_name", "enabled", "rollout_pct", "updated_at"],
                    "types": ["int", "varchar(64)", "boolean", "int", "datetime"],
                    "rows": [
                        [1, "new_dashboard_ui", True, 50, "2025-09-01 00:00:00"],
                        [2, "graphql_api_v2", False, 0, "2025-08-15 00:00:00"],
                        [3, "enhanced_analytics", True, 100, "2025-07-20 00:00:00"],
                    ],
                },
                "analytics_events": {
                    "columns": ["id", "event_type", "user_id", "properties", "created_at"],
                    "types": ["int", "varchar(64)", "int", "jsonb", "datetime"],
                    "rows": [
                        [1, "page_view", 2, '{"page": "/dashboard"}', "2025-09-15 09:00:00"],
                        [2, "api_call", 3, '{"endpoint": "/v1/deploy"}', "2025-09-15 09:05:00"],
                    ],
                },
            },
            "staging": {
                "users": {
                    "columns": ["id", "email", "username", "role", "created_at"],
                    "types": ["int", "varchar(255)", "varchar(64)", "varchar(32)", "datetime"],
                    "rows": [
                        [1, "test@nebulabyte.io", "testuser", "tester", "2025-01-01 00:00:00"],
                    ],
                },
            },
            "analytics": {
                "analytics_events": {
                    "columns": ["id", "event_type", "user_id", "properties", "created_at"],
                    "types": ["int", "varchar(64)", "int", "jsonb", "datetime"],
                    "rows": [
                        [1, "signup", 1, '{"source": "organic"}', "2025-10-01 12:00:00"],
                    ],
                },
            },
        },
    },
    "critical_infrastructure": {
        "databases": ["scada", "staging", "audit"],
        "tables": {
            "scada": {
                "sensors": {
                    "columns": ["id", "sensor_tag", "sensor_type", "unit", "location", "last_reading"],
                    "types": ["int", "varchar(32)", "varchar(32)", "varchar(16)", "varchar(64)", "float"],
                    "rows": [
                        [1, "FT-101", "flow_transmitter", "GPM", "Intake Pump Station A", 1250.5],
                        [2, "PT-201", "pressure_transmitter", "PSI", "Main Distribution Line", 65.2],
                        [3, "VT-301", "voltage_sensor", "kV", "Substation 3 Bus A", 138.1],
                    ],
                },
                "alarms": {
                    "columns": ["id", "sensor_tag", "alarm_type", "priority", "message", "triggered_at"],
                    "types": ["int", "varchar(32)", "varchar(16)", "int", "varchar(255)", "datetime"],
                    "rows": [
                        [1, "PT-201", "high", 2, "Pressure above setpoint 70 PSI", "2025-09-01 14:30:00"],
                        [2, "FT-101", "low", 3, "Flow rate below minimum threshold", "2025-09-02 03:15:00"],
                    ],
                },
                "control_points": {
                    "columns": ["id", "tag", "description", "protocol", "address", "current_value"],
                    "types": ["int", "varchar(32)", "varchar(128)", "varchar(16)", "varchar(32)", "float"],
                    "rows": [
                        [1, "CV-101", "Intake valve position", "modbus", "40001", 75.0],
                        [2, "SP-201", "Booster pump speed", "dnp3", "AI:0", 1800.0],
                    ],
                },
                "maintenance_logs": {
                    "columns": ["id", "asset_tag", "work_order", "technician", "description", "completed_at"],
                    "types": ["int", "varchar(32)", "varchar(16)", "varchar(64)", "text", "datetime"],
                    "rows": [
                        [
                            1,
                            "PMP-A01",
                            "WO-2025-0892",
                            "Brandon Harris",
                            "Replaced intake pump seal",
                            "2025-08-20 16:00:00",
                        ],
                        [
                            2,
                            "VLV-C03",
                            "WO-2025-0905",
                            "Rosa Garcia",
                            "Calibrated control valve actuator",
                            "2025-09-01 10:00:00",
                        ],
                    ],
                },
                "operator_actions": {
                    "columns": ["id", "operator", "action", "target_tag", "old_value", "new_value", "timestamp"],
                    "types": [
                        "int",
                        "varchar(32)",
                        "varchar(32)",
                        "varchar(32)",
                        "varchar(32)",
                        "varchar(32)",
                        "datetime",
                    ],
                    "rows": [
                        [1, "ops-rgarcia", "setpoint_change", "CV-101", "50.0", "75.0", "2025-09-01 06:00:00"],
                        [2, "eng-bharris", "mode_change", "SP-201", "auto", "manual", "2025-09-01 14:35:00"],
                    ],
                },
            },
            "staging": {
                "sensors": {
                    "columns": ["id", "sensor_tag", "sensor_type", "unit", "location", "last_reading"],
                    "types": ["int", "varchar(32)", "varchar(32)", "varchar(16)", "varchar(64)", "float"],
                    "rows": [
                        [1, "TEST-FT-001", "flow_transmitter", "GPM", "Test Loop", 0.0],
                    ],
                },
            },
            "audit": {
                "operator_actions": {
                    "columns": ["id", "operator", "action", "target_tag", "old_value", "new_value", "timestamp"],
                    "types": [
                        "int",
                        "varchar(32)",
                        "varchar(32)",
                        "varchar(32)",
                        "varchar(32)",
                        "varchar(32)",
                        "datetime",
                    ],
                    "rows": [
                        [1, "svc-historian", "data_export", "ALL", "", "", "2025-09-01 00:00:00"],
                    ],
                },
            },
        },
    },
}

_INDUSTRY_ALIASES = {
    "cloud infrastructure": "tech",
    "startup": "tech",
    "finance": "fintech",
}

_DEFAULT_INDUSTRY = "tech"


def _resolve_industry(profile: DecoyProfile) -> str:
    industry = profile.organization.industry.lower().strip()
    if industry in INDUSTRY_SCHEMAS:
        return industry
    return _INDUSTRY_ALIASES.get(industry, _DEFAULT_INDUSTRY)


def _apply_profile_context(schema: dict, profile: DecoyProfile) -> dict:
    org = profile.organization
    domain = org.domain

    result = copy.deepcopy(schema)

    for db_tables in result["tables"].values():
        for table in db_tables.values():
            for row in table["rows"]:
                for i, cell in enumerate(row):
                    if isinstance(cell, str) and "acme" in cell.lower():
                        row[i] = cell.replace("acme", org.name.lower().replace(" ", "-"))
                    if isinstance(cell, str) and "acme.io" in cell:
                        row[i] = cell.replace("acme.io", domain)

    [u.username for u in profile.users]
    for db_tables in result["tables"].values():
        for table in db_tables.values():
            for row in table["rows"]:
                for i, cell in enumerate(row):
                    if isinstance(cell, str) and cell.startswith("{{") and cell.endswith("}}"):
                        placeholder = cell[2:-2].strip()
                        if placeholder == "patient_name":
                            row[i] = "REDACTED-PHI"
                        elif placeholder == "employee_name":
                            row[i] = "REDACTED-PII"

    return result


def generate_schema(profile: DecoyProfile) -> dict:
    industry = _resolve_industry(profile)
    base = INDUSTRY_SCHEMAS.get(industry, INDUSTRY_SCHEMAS[_DEFAULT_INDUSTRY])
    return _apply_profile_context(base, profile)


def get_available_industries() -> list[str]:
    return sorted(INDUSTRY_SCHEMAS.keys())
