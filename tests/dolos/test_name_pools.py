import pytest

from dolos.name_pools import POOLS, CompanyIdentity, pick_identity

EXPECTED_INDUSTRIES = ["fintech", "defense", "healthcare", "government", "critical_infrastructure", "cloud"]

EXPECTED_SIZES = {
    "fintech": ["startup", "smb"],
    "defense": ["startup", "smb"],
    "healthcare": ["startup", "smb"],
    "government": ["smb", "enterprise"],
    "critical_infrastructure": ["smb", "enterprise"],
    "cloud": ["startup", "smb"],
}

MIN_POOL_SIZE = 15


class TestPoolStructure:
    def test_all_industries_present(self):
        for industry in EXPECTED_INDUSTRIES:
            assert industry in POOLS, f"Missing industry: {industry}"

    @pytest.mark.parametrize("industry", EXPECTED_INDUSTRIES)
    def test_each_industry_has_expected_sizes(self, industry):
        for size in EXPECTED_SIZES[industry]:
            assert size in POOLS[industry], f"Missing size '{size}' in industry '{industry}'"

    @pytest.mark.parametrize("industry", EXPECTED_INDUSTRIES)
    def test_minimum_pool_size(self, industry):
        for size, pool in POOLS[industry].items():
            assert (
                len(pool) >= MIN_POOL_SIZE
            ), f"Pool {industry}/{size} has {len(pool)} entries, need at least {MIN_POOL_SIZE}"

    @pytest.mark.parametrize("industry", EXPECTED_INDUSTRIES)
    def test_all_entries_are_company_identity(self, industry):
        for size, pool in POOLS[industry].items():
            for entry in pool:
                assert isinstance(
                    entry, CompanyIdentity
                ), f"Entry in {industry}/{size} is not CompanyIdentity: {type(entry)}"


class TestDomains:
    @pytest.mark.parametrize("industry", EXPECTED_INDUSTRIES)
    def test_domains_contain_dot(self, industry):
        for _size, pool in POOLS[industry].items():
            for entry in pool:
                assert "." in entry.domain, f"Domain missing dot: {entry.domain} ({entry.name})"

    @pytest.mark.parametrize("industry", EXPECTED_INDUSTRIES)
    def test_domains_no_spaces(self, industry):
        for _size, pool in POOLS[industry].items():
            for entry in pool:
                assert " " not in entry.domain, f"Domain has spaces: {entry.domain} ({entry.name})"


class TestNoDuplicates:
    @pytest.mark.parametrize("industry", EXPECTED_INDUSTRIES)
    def test_no_duplicate_names_within_pool(self, industry):
        for size, pool in POOLS[industry].items():
            names = [entry.name for entry in pool]
            duplicates = [n for n in names if names.count(n) > 1]
            assert len(duplicates) == 0, f"Duplicate names in {industry}/{size}: {set(duplicates)}"


class TestPickIdentity:
    def test_returns_company_identity(self):
        result = pick_identity("fintech", "startup")
        assert isinstance(result, CompanyIdentity)

    def test_seeded_picks_are_deterministic(self):
        a = pick_identity("fintech", "startup", seed=42)
        b = pick_identity("fintech", "startup", seed=42)
        assert a.name == b.name
        assert a.domain == b.domain

    def test_different_seeds_give_different_results(self):
        a = pick_identity("cloud", "smb", seed=1)
        b = pick_identity("cloud", "smb", seed=9999)
        assert a.name != b.name

    def test_invalid_industry_raises(self):
        with pytest.raises(ValueError, match="Unknown industry"):
            pick_identity("fake_industry", "startup")

    def test_invalid_size_raises(self):
        with pytest.raises(ValueError, match="Unknown size"):
            pick_identity("fintech", "enterprise")

    @pytest.mark.parametrize("industry", EXPECTED_INDUSTRIES)
    def test_pick_works_for_all_industries(self, industry):
        for size in EXPECTED_SIZES[industry]:
            result = pick_identity(industry, size, seed=0)
            assert result.name
            assert result.domain


class TestDefenseCageCodes:
    def test_defense_entries_have_cage_codes(self):
        for _size, pool in POOLS["defense"].items():
            for entry in pool:
                assert entry.cage_code, f"Defense entry missing CAGE code: {entry.name}"
                assert len(entry.cage_code) == 5, f"CAGE code wrong length for {entry.name}: {entry.cage_code}"
