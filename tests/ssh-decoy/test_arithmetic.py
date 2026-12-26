import pytest
from command_router import CommandRouter
from cow_filesystem import SessionFilesystem
from filesystem import VirtualFilesystem
from session import SessionState


class _FakeConfig:
    def __init__(self, tier=2, hostname="test-host", **kw):
        self.tier = tier
        self.hostname = hostname
        self.domain = "test.local"
        self.name = "test-decoy"
        self.profile_name = ""
        self.inference_endpoint = "http://localhost:8000"
        self.max_session_tokens = 4096
        self.temperature = 0.3
        self.fast_path_commands = []
        self.filter_patterns = []
        self.custom_responses = {}
        for k, v in kw.items():
            setattr(self, k, v)


@pytest.fixture
def fs():
    vfs = VirtualFilesystem()
    vfs._build_base_skeleton()
    vfs.create_directory("/home/admin")
    return SessionFilesystem(vfs)


@pytest.fixture
def state():
    return SessionState(
        hostname="test-host",
        username="admin",
        uid=1000,
        home="/home/admin",
        cwd="/home/admin",
    )


@pytest.fixture
def router():
    config = _FakeConfig(tier=2)
    return CommandRouter(config)


class TestArithmeticExpansion:
    @pytest.mark.asyncio
    async def test_basic_addition(self, router, state, fs):
        result = await router.route("echo $((2+2))", state, fs, tier=2)
        assert "4" in result

    @pytest.mark.asyncio
    async def test_subtraction(self, router, state, fs):
        result = await router.route("echo $((10-3))", state, fs, tier=2)
        assert "7" in result

    @pytest.mark.asyncio
    async def test_multiplication(self, router, state, fs):
        result = await router.route("echo $((3*4))", state, fs, tier=2)
        assert "12" in result

    @pytest.mark.asyncio
    async def test_integer_division(self, router, state, fs):
        result = await router.route("echo $((10/3))", state, fs, tier=2)
        assert "3" in result

    @pytest.mark.asyncio
    async def test_modulo(self, router, state, fs):
        result = await router.route("echo $((10%3))", state, fs, tier=2)
        assert "1" in result

    @pytest.mark.asyncio
    async def test_parentheses(self, router, state, fs):
        result = await router.route("echo $(( (2+3) * 4 ))", state, fs, tier=2)
        assert "20" in result

    @pytest.mark.asyncio
    async def test_nested_expression(self, router, state, fs):
        result = await router.route("echo $(( (10 - 2) / 4 ))", state, fs, tier=2)
        assert "2" in result


class TestArithmeticWithVariables:
    @pytest.mark.asyncio
    async def test_variable_in_arithmetic(self, router, state, fs):
        state.env["x"] = "5"
        result = await router.route("echo $((x+1))", state, fs, tier=2)
        assert "6" in result

    @pytest.mark.asyncio
    async def test_two_variables(self, router, state, fs):
        state.env["a"] = "10"
        state.env["b"] = "3"
        result = await router.route("echo $((a+b))", state, fs, tier=2)
        assert "13" in result


class TestArithmeticEdgeCases:
    @pytest.mark.asyncio
    async def test_zero_result(self, router, state, fs):
        result = await router.route("echo $((0*100))", state, fs, tier=2)
        assert "0" in result

    @pytest.mark.asyncio
    async def test_negative_result(self, router, state, fs):
        result = await router.route("echo $((3-10))", state, fs, tier=2)
        assert "-7" in result

    @pytest.mark.asyncio
    async def test_invalid_expression_returns_zero(self, router, state, fs):
        result = await router.route("echo $((abc))", state, fs, tier=2)
        assert "0" in result

    @pytest.mark.asyncio
    async def test_multiple_expansions(self, router, state, fs):
        result = await router.route("echo $((1+1)) $((2+2))", state, fs, tier=2)
        assert "2" in result
        assert "4" in result


class TestExpandArithmeticMethod:
    def test_direct_method_call(self, router, state):
        result = router._expand_arithmetic("val=$((5+3))", state)
        assert "val=8" in result

    def test_no_arithmetic_passthrough(self, router, state):
        result = router._expand_arithmetic("echo hello", state)
        assert result == "echo hello"

    def test_spaces_in_expression(self, router, state):
        result = router._expand_arithmetic("echo $(( 2 + 2 ))", state)
        assert "4" in result
