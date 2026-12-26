"""
CI/CDecoy -- Cloud CLI Enrichment Tests (v0.3.0)

Tests for cloud service discovery pattern detection in cti/enrichment.py.
"""

from enrichment import classify_command


class TestAWSDiscovery:
    def test_aws_s3_ls(self):
        result = classify_command("aws s3 ls")
        assert any(t["technique_id"] == "T1580" for t in result["mitre_techniques"])

    def test_aws_ec2_describe(self):
        result = classify_command("aws ec2 describe-instances")
        assert any(t["technique_id"] == "T1580" for t in result["mitre_techniques"])

    def test_aws_iam_list_users(self):
        result = classify_command("aws iam list-users")
        techs = [t["technique_id"] for t in result["mitre_techniques"]]
        assert "T1087.004" in techs

    def test_aws_sts_get_caller_identity(self):
        result = classify_command("aws sts get-caller-identity")
        assert any(t["technique_id"] == "T1580" for t in result["mitre_techniques"])


class TestGCloudDiscovery:
    def test_gcloud_compute_instances(self):
        result = classify_command("gcloud compute instances list")
        assert any(t["technique_id"] == "T1580" for t in result["mitre_techniques"])

    def test_gcloud_iam_service_accounts(self):
        result = classify_command("gcloud iam service-accounts list")
        techs = [t["technique_id"] for t in result["mitre_techniques"]]
        assert "T1087.004" in techs


class TestAzureDiscovery:
    def test_az_vm_list(self):
        result = classify_command("az vm list")
        assert any(t["technique_id"] == "T1580" for t in result["mitre_techniques"])

    def test_az_ad_user_list(self):
        result = classify_command("az ad user list")
        techs = [t["technique_id"] for t in result["mitre_techniques"]]
        assert "T1087.004" in techs

    def test_az_storage_account_list(self):
        result = classify_command("az storage account list")
        assert any(t["technique_id"] == "T1580" for t in result["mitre_techniques"])


class TestIMDS:
    def test_aws_imds(self):
        result = classify_command("curl http://169.254.169.254/latest/meta-data/")
        assert any(t["technique_id"] == "T1552.005" for t in result["mitre_techniques"])

    def test_gcp_metadata(self):
        result = classify_command("curl http://metadata.google.internal/computeMetadata/v1/")
        assert any(t["technique_id"] == "T1552.005" for t in result["mitre_techniques"])


class TestCloudDiscoverySeverity:
    def test_cloud_infra_discovery_medium(self):
        result = classify_command("aws ec2 describe-instances")
        assert result["severity"] == "medium"

    def test_imds_access_high(self):
        result = classify_command("curl http://169.254.169.254/latest/meta-data/")
        assert result["severity"] == "high"
