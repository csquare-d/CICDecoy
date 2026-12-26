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
    vfs.create_file("/tmp/real.txt", content="real content")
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


class TestSymlinkCreation:
    def test_create_symlink_in_base_fs(self):
        vfs = VirtualFilesystem()
        vfs._build_base_skeleton()
        vfs.create_file("/tmp/target.txt", content="target content")
        ok = vfs.create_symlink("/tmp/link.txt", "/tmp/target.txt")
        assert ok is True
        node = vfs.get_node("/tmp/link.txt")
        assert node is not None
        assert node.is_symlink is True
        assert node.symlink_target == "/tmp/target.txt"

    def test_create_symlink_in_session_fs(self, fs):
        ok = fs.create_symlink("/tmp/link.txt", "/tmp/real.txt")
        assert ok is True
        node = fs.get_node("/tmp/link.txt")
        assert node is not None
        assert node.is_symlink is True

    @pytest.mark.asyncio
    async def test_ln_s_command(self, router, state, fs):
        result = await router.route("ln -s /tmp/real.txt /tmp/link.txt", state, fs, tier=2)
        assert result == ""
        assert fs.get_node("/tmp/link.txt") is not None

    @pytest.mark.asyncio
    async def test_ln_without_s_fails(self, router, state, fs):
        result = await router.route("ln /tmp/real.txt /tmp/link.txt", state, fs, tier=2)
        assert "Operation not permitted" in result


class TestSymlinkResolution:
    def test_read_through_symlink(self, fs):
        fs.create_symlink("/tmp/link.txt", "/tmp/real.txt")
        content = fs.read_file("/tmp/link.txt")
        assert content == "real content"

    def test_readlink_returns_target(self, fs):
        fs.create_symlink("/tmp/link.txt", "/tmp/real.txt")
        target = fs.readlink("/tmp/link.txt")
        assert target == "/tmp/real.txt"

    def test_readlink_on_non_symlink(self, fs):
        result = fs.readlink("/tmp/real.txt")
        assert result is None

    @pytest.mark.asyncio
    async def test_readlink_command(self, router, state, fs):
        fs.create_symlink("/tmp/link.txt", "/tmp/real.txt")
        result = await router.route("readlink /tmp/link.txt", state, fs, tier=2)
        assert result == "/tmp/real.txt"

    @pytest.mark.asyncio
    async def test_cat_symlink(self, router, state, fs):
        fs.create_symlink("/tmp/link.txt", "/tmp/real.txt")
        result = await router.route("cat /tmp/link.txt", state, fs, tier=2)
        assert "real content" in result

    def test_resolve_symlink_base_fs(self):
        vfs = VirtualFilesystem()
        vfs._build_base_skeleton()
        vfs.create_file("/tmp/target.txt", content="base target")
        vfs.create_symlink("/tmp/link.txt", "/tmp/target.txt")
        content = vfs.read_file("/tmp/link.txt")
        assert content == "base target"


class TestSymlinkLoopPrevention:
    def test_symlink_loop_returns_none(self, fs):
        fs.create_symlink("/tmp/loop_a", "/tmp/loop_b")
        fs.create_symlink("/tmp/loop_b", "/tmp/loop_a")
        resolved = fs.resolve_symlink("/tmp/loop_a")
        assert resolved is None

    def test_read_through_loop_returns_none(self, fs):
        fs.create_symlink("/tmp/loop_a", "/tmp/loop_b")
        fs.create_symlink("/tmp/loop_b", "/tmp/loop_a")
        content = fs.read_file("/tmp/loop_a")
        assert content is None

    def test_deep_chain_limited(self, fs):
        for i in range(15):
            fs.create_symlink(f"/tmp/chain_{i}", f"/tmp/chain_{i+1}")
        fs.create_file("/tmp/chain_15", content="deep")
        resolved = fs.resolve_symlink("/tmp/chain_0")
        assert resolved is None


class TestSymlinkLsDisplay:
    def test_ls_long_shows_symlink_indicator(self, fs):
        fs.create_symlink("/tmp/link.txt", "/tmp/real.txt")
        listing = fs.list_directory("/tmp", long_format=True, show_hidden=False)
        assert "link.txt -> /tmp/real.txt" in listing
        assert listing.count("lrwxrwxrwx") >= 1

    def test_base_fs_format_long_symlink(self):
        vfs = VirtualFilesystem()
        vfs._build_base_skeleton()
        vfs.create_symlink("/tmp/mylink", "/etc/passwd")
        listing = vfs.list_directory("/tmp", long_format=True)
        assert "mylink -> /etc/passwd" in listing
        assert "lrwxrwxrwx" in listing


class TestSymlinkRelativePath:
    def test_relative_symlink_resolution(self, fs):
        fs.create_directory("/tmp/subdir")
        fs.create_file("/tmp/subdir/target.txt", content="relative target")
        fs.create_symlink("/tmp/subdir/link.txt", "target.txt")
        content = fs.read_file("/tmp/subdir/link.txt")
        assert content == "relative target"
