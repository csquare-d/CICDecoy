"""
CI/CDecoy -- Tool Signature Detection Tests (v0.3.0)

Tests for new tool signatures added in cti/enrichment.py.
"""

from enrichment import TOOL_CATEGORIES, TOOL_SIGNATURES, classify_command


class TestMythicC2:
    def test_mythic_keyword(self):
        result = classify_command("mythic-cli start")
        assert "mythic" in result["tool_signatures"]

    def test_mythic_severity_critical(self):
        result = classify_command("mythic-cli start")
        assert result["severity"] == "critical"


class TestPoshC2:
    def test_poshc2_keyword(self):
        result = classify_command("poshc2 --server https://c2.evil.com")
        assert "poshc2" in result["tool_signatures"]

    def test_invoke_dcom(self):
        result = classify_command("Invoke-DCOM -Target 10.0.0.5")
        assert "poshc2" in result["tool_signatures"]


class TestSAMRDump:
    def test_samrdump(self):
        result = classify_command("samrdump.py domain/admin@target")
        assert "samrdump" in result["tool_signatures"]


class TestProcdump:
    def test_procdump_lsass(self):
        result = classify_command("procdump -ma lsass.dmp lsass")
        assert "procdump" in result["tool_signatures"]


class TestMimikatz:
    def test_sekurlsa(self):
        result = classify_command("sekurlsa::logonpasswords")
        assert "mimikatz" in result["tool_signatures"]

    def test_lsadump_dcsync(self):
        result = classify_command("lsadump::dcsync /user:admin")
        assert "mimikatz" in result["tool_signatures"]

    def test_mimikatz_keyword(self):
        result = classify_command("mimikatz.exe")
        assert "mimikatz" in result["tool_signatures"]


class TestBloodHound:
    def test_invoke_bloodhound(self):
        result = classify_command("Invoke-BloodHound -CollectionMethod All")
        assert "bloodhound" in result["tool_signatures"]

    def test_sharphound(self):
        result = classify_command("SharpHound.exe -c All")
        assert "bloodhound" in result["tool_signatures"]


class TestSliverC2:
    def test_sliver_client(self):
        result = classify_command("sliver-client connect 10.0.0.1")
        assert "sliver" in result["tool_signatures"]


class TestHavocC2:
    def test_havoc_client(self):
        result = classify_command("havoc-client --server https://c2.evil.com")
        assert "havoc" in result["tool_signatures"]

    def test_havoc_c2_keyword(self):
        result = classify_command("havoc c2 start")
        assert "havoc" in result["tool_signatures"]


class TestRubeus:
    def test_rubeus_asktgt(self):
        result = classify_command("rubeus asktgt /user:admin /password:pass")
        assert "rubeus" in result["tool_signatures"]

    def test_rubeus_kerberoast(self):
        result = classify_command("rubeus kerberoast")
        assert "rubeus" in result["tool_signatures"]


class TestCertipy:
    def test_certipy(self):
        result = classify_command("certipy find -u user@domain.local")
        assert "certipy" in result["tool_signatures"]

    def test_certify(self):
        result = classify_command("certify find /vulnerable")
        assert "certipy" in result["tool_signatures"]


class TestChisel:
    def test_chisel_server(self):
        result = classify_command("chisel server --reverse --port 8080")
        assert "chisel" in result["tool_signatures"]

    def test_chisel_client(self):
        result = classify_command("chisel client 10.0.0.1:8080 R:socks")
        assert "chisel" in result["tool_signatures"]


class TestNewToolCategories:
    def test_all_new_tools_have_categories(self):
        for _, tool_name in TOOL_SIGNATURES:
            assert tool_name in TOOL_CATEGORIES, f"Missing category for tool: {tool_name}"

    def test_mythic_is_c2(self):
        assert TOOL_CATEGORIES["mythic"] == "c2"

    def test_poshc2_is_c2(self):
        assert TOOL_CATEGORIES["poshc2"] == "c2"

    def test_cdk_is_enumeration(self):
        assert TOOL_CATEGORIES["cdk"] == "enumeration"

    def test_certipy_is_credential(self):
        assert TOOL_CATEGORIES["certipy"] == "credential"
