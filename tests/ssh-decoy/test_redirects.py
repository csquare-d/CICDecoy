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
    vfs.create_file("/tmp/input.txt", content="input data")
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


class TestInputRedirection:
    @pytest.mark.asyncio
    async def test_input_redirect_from_file(self, router, state, fs):
        result = await router.route("cat < /tmp/input.txt", state, fs, tier=2)
        assert result is not None

    @pytest.mark.asyncio
    async def test_input_redirect_nonexistent_file(self, router, state, fs):
        result = await router.route("cat < /tmp/nope.txt", state, fs, tier=2)
        assert "No such file" in result


class TestStderrRedirection:
    @pytest.mark.asyncio
    async def test_stderr_redirect_stripped(self, router, state, fs):
        result = await router.route("echo hello 2> /dev/null", state, fs, tier=2)
        assert "hello" in result

    @pytest.mark.asyncio
    async def test_stderr_append_stripped(self, router, state, fs):
        result = await router.route("echo hello 2>> /tmp/err.log", state, fs, tier=2)
        assert "hello" in result

    @pytest.mark.asyncio
    async def test_stderr_merge_into_stdout(self, router, state, fs):
        result = await router.route("echo hello 2>&1", state, fs, tier=2)
        assert "hello" in result


class TestCombinedRedirection:
    @pytest.mark.asyncio
    async def test_ampersand_redirect_write(self, router, state, fs):
        await router.route("echo combined &> /tmp/both.txt", state, fs, tier=2)
        content = fs.read_file("/tmp/both.txt")
        assert content is not None
        assert "combined" in content

    @pytest.mark.asyncio
    async def test_ampersand_redirect_append(self, router, state, fs):
        fs.create_file("/tmp/both.txt", content="first\n")
        await router.route("echo second &>> /tmp/both.txt", state, fs, tier=2)
        content = fs.read_file("/tmp/both.txt")
        assert "first" in content
        assert "second" in content


class TestExistingRedirection:
    @pytest.mark.asyncio
    async def test_stdout_write_still_works(self, router, state, fs):
        await router.route("echo data > /tmp/out.txt", state, fs, tier=2)
        content = fs.read_file("/tmp/out.txt")
        assert "data" in content

    @pytest.mark.asyncio
    async def test_stdout_append_still_works(self, router, state, fs):
        fs.create_file("/tmp/out.txt", content="first\n")
        await router.route("echo second >> /tmp/out.txt", state, fs, tier=2)
        content = fs.read_file("/tmp/out.txt")
        assert "first" in content
        assert "second" in content
