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
    vfs.create_file(
        "/tmp/test.sh",
        content="#!/bin/bash\necho hello\necho world\n",
        permissions="0755",
    )
    vfs.create_file(
        "/tmp/noexec.sh",
        content="#!/bin/bash\necho nope\n",
        permissions="0644",
    )
    vfs.create_file(
        "/tmp/script.py",
        content="#!/usr/bin/env python3\nprint('hello from python')\n",
        permissions="0755",
    )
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


class TestBashScriptExecution:
    @pytest.mark.asyncio
    async def test_bash_script(self, router, state, fs):
        result = await router.route("bash /tmp/test.sh", state, fs, tier=2)
        assert "hello" in result
        assert "world" in result

    @pytest.mark.asyncio
    async def test_sh_script(self, router, state, fs):
        result = await router.route("sh /tmp/test.sh", state, fs, tier=2)
        assert "hello" in result
        assert "world" in result

    @pytest.mark.asyncio
    async def test_bash_nonexistent_script(self, router, state, fs):
        result = await router.route("bash /tmp/nope.sh", state, fs, tier=2)
        assert "No such file" in result

    @pytest.mark.asyncio
    async def test_script_skips_comments(self, router, state, fs):
        fs.create_file("/tmp/comments.sh", content="# comment\necho visible\n# another comment\n")
        result = await router.route("bash /tmp/comments.sh", state, fs, tier=2)
        assert "visible" in result
        assert "comment" not in result.split("\n")[0]

    @pytest.mark.asyncio
    async def test_script_skips_empty_lines(self, router, state, fs):
        fs.create_file("/tmp/empty.sh", content="\n\necho ok\n\n")
        result = await router.route("bash /tmp/empty.sh", state, fs, tier=2)
        assert "ok" in result


class TestPythonScriptExecution:
    @pytest.mark.asyncio
    async def test_python3_script_with_print(self, router, state, fs):
        result = await router.route("python3 /tmp/script.py", state, fs, tier=2)
        assert "Hello" in result

    @pytest.mark.asyncio
    async def test_python3_nonexistent(self, router, state, fs):
        result = await router.route("python3 /tmp/nope.py", state, fs, tier=2)
        assert "No such file" in result or "can't open" in result

    @pytest.mark.asyncio
    async def test_python3_no_print(self, router, state, fs):
        fs.create_file("/tmp/noprint.py", content="x = 5\ny = 10\n")
        result = await router.route("python3 /tmp/noprint.py", state, fs, tier=2)
        assert result == ""


class TestDirectExecution:
    @pytest.mark.asyncio
    async def test_dot_slash_executable(self, router, state, fs):
        state.cwd = "/tmp"
        result = await router.route("./test.sh", state, fs, tier=2)
        assert "hello" in result
        assert "world" in result

    @pytest.mark.asyncio
    async def test_dot_slash_no_exec_permission(self, router, state, fs):
        state.cwd = "/tmp"
        result = await router.route("./noexec.sh", state, fs, tier=2)
        assert "Permission denied" in result

    @pytest.mark.asyncio
    async def test_absolute_path_execution(self, router, state, fs):
        result = await router.route("/tmp/test.sh", state, fs, tier=2)
        assert "hello" in result

    @pytest.mark.asyncio
    async def test_nonexistent_script(self, router, state, fs):
        result = await router.route("./doesnt_exist.sh", state, fs, tier=2)
        assert "No such file" in result


class TestChmodAndExecute:
    @pytest.mark.asyncio
    async def test_chmod_then_execute(self, router, state, fs):
        fs.create_file("/tmp/runme.sh", content="echo success\n", permissions="0644", owner="admin")
        await router.route("chmod +x /tmp/runme.sh", state, fs, tier=2)
        result = await router.route("/tmp/runme.sh", state, fs, tier=2)
        assert "success" in result


class TestScriptLineCap:
    @pytest.mark.asyncio
    async def test_script_capped_at_100_lines(self, router, state, fs):
        lines = ["echo line"] * 150
        fs.create_file("/tmp/big.sh", content="\n".join(lines), permissions="0755")
        result = await router.route("bash /tmp/big.sh", state, fs, tier=2)
        output_lines = [line for line in result.split("\n") if line.strip()]
        assert len(output_lines) <= 100


class TestExecuteScriptMethod:
    @pytest.mark.asyncio
    async def test_direct_method(self, router, state, fs):
        result = await router.execute_script(
            "echo one\necho two\n",
            state,
            fs,
            tier=2,
        )
        assert "one" in result
        assert "two" in result
