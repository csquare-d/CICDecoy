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


class TestHeredocParsing:
    def test_process_heredoc_basic(self, router):
        cmd_part, content = router.process_heredoc(
            "cat << EOF",
            ["line 1", "line 2", "EOF"],
        )
        assert cmd_part == "cat"
        assert content == "line 1\nline 2"

    def test_process_heredoc_with_redirect(self, router):
        cmd_part, content = router.process_heredoc(
            "cat > /tmp/output.txt << EOF",
            ["hello world", "second line", "EOF"],
        )
        assert cmd_part == "cat"
        assert content == "hello world\nsecond line"

    def test_process_heredoc_strip_tabs(self, router):
        cmd_part, content = router.process_heredoc(
            "cat <<- MARKER",
            ["\thello", "\tworld", "MARKER"],
        )
        assert cmd_part == "cat"
        assert content == "hello\nworld"

    def test_process_heredoc_quoted_delimiter(self, router):
        cmd_part, content = router.process_heredoc(
            "cat << 'END'",
            ["no expansion", "END"],
        )
        assert cmd_part == "cat"
        assert content == "no expansion"

    def test_process_heredoc_empty_body(self, router):
        cmd_part, content = router.process_heredoc(
            "cat << EOF",
            ["EOF"],
        )
        assert cmd_part == "cat"
        assert content == ""

    def test_non_heredoc_returns_original(self, router):
        cmd_part, content = router.process_heredoc(
            "echo hello",
            ["some line"],
        )
        assert cmd_part == "echo hello"
        assert content == ""


class TestHeredocRouting:
    @pytest.mark.asyncio
    async def test_heredoc_command_runs(self, router, state, fs):
        result = await router.route("cat << EOF", state, fs, tier=2)
        assert result is not None

    @pytest.mark.asyncio
    async def test_heredoc_with_dash(self, router, state, fs):
        result = await router.route("cat <<- DELIM", state, fs, tier=2)
        assert result is not None


class TestHeredocMultiline:
    def test_multiline_content_collected(self, router):
        lines = [
            "#!/bin/bash",
            "echo hello",
            "echo world",
            "SCRIPT",
        ]
        cmd_part, content = router.process_heredoc("cat << SCRIPT", lines)
        assert "echo hello" in content
        assert "echo world" in content

    def test_delimiter_not_included(self, router):
        lines = ["data", "EOF"]
        cmd_part, content = router.process_heredoc("cat << EOF", lines)
        assert "EOF" not in content
        assert content == "data"
