"""
CI/CDecoy — SFTP & SCP Code Path Tests

Comprehensive tests for the DecoySFTPServer class and the _handle_scp /
_scp_receive functions.  These code paths previously had zero test
coverage.  Tests mock asyncssh objects and the event emitter so no
real SSH connections are needed.
"""

import stat as stat_mod
from unittest.mock import AsyncMock, MagicMock

# We also need asyncssh for exception types and constants
import asyncssh
import pytest

# The conftest.py for this directory inserts ssh-decoy/ at the front of
# sys.path, so we can import production modules directly.
from cow_filesystem import SessionFilesystem
from filesystem import VirtualFilesystem

# Import the pieces under test from server.py
from server import (
    _SFTP_MAX_FILE_SIZE,
    DecoySFTPServer,
    _DecoySFTPHandle,
    _handle_scp,
    _scp_receive,
)

# ---------------------------------------------------------------------------
# Helpers / Fixtures
# ---------------------------------------------------------------------------


def _make_base_fs():
    """Create a base VirtualFilesystem with a skeleton and sample files."""
    vfs = VirtualFilesystem()
    vfs._build_base_skeleton()
    # The base skeleton only creates /home — we need /home/admin for the test user.
    vfs.create_directory("/home/admin", parents=True)
    vfs.create_file("/home/admin/readme.txt", content="hello world")
    vfs.create_file("/home/admin/.bashrc", content="export PS1='$ '")
    vfs.create_directory("/home/admin/Documents")
    vfs.create_file("/home/admin/Documents/report.pdf", content="PDF DATA")
    return vfs


@pytest.fixture
def base_fs():
    return _make_base_fs()


@pytest.fixture
def cow(base_fs):
    return SessionFilesystem(base_fs)


def _make_sftp_server(cow, username="admin", home="/home/admin"):
    """Build a DecoySFTPServer without a real SSH channel.

    We bypass __init__ entirely and wire up the internal attributes
    that the methods under test rely on.
    """
    srv = object.__new__(DecoySFTPServer)
    srv._decoy_fs = cow
    srv._emitter = AsyncMock()
    srv._conn_id = "test-conn-001"
    srv._client_ip = "10.0.0.1"
    srv._username = username
    srv._home = home
    srv._honeytoken_registry = None
    return srv


@pytest.fixture
def sftp(cow):
    return _make_sftp_server(cow)


# ---------------------------------------------------------------------------
# SFTP — Reading
# ---------------------------------------------------------------------------


class TestSFTPRead:
    def test_sftp_read_returns_file_content(self, sftp, cow):
        """Reading a file that exists in the filesystem returns its bytes."""
        # open() needs the file to exist — it does via base_fs
        handle = sftp.open(b"readme.txt", asyncssh.FXF_READ, asyncssh.SFTPAttrs())
        data = sftp.read(handle, 0, 4096)
        assert data == b"hello world"

    def test_sftp_read_nonexistent_file_raises(self, sftp):
        """Opening a nonexistent file for reading raises SFTPNoSuchFile."""
        with pytest.raises(asyncssh.SFTPNoSuchFile):
            sftp.open(b"does_not_exist.txt", asyncssh.FXF_READ, asyncssh.SFTPAttrs())

    def test_sftp_read_with_offset(self, sftp):
        """Reading at an offset returns the correct slice."""
        handle = sftp.open(b"readme.txt", asyncssh.FXF_READ, asyncssh.SFTPAttrs())
        data = sftp.read(handle, 6, 5)
        assert data == b"world"

    def test_sftp_read_beyond_eof_returns_empty(self, sftp):
        """Reading past end of file returns empty bytes."""
        handle = sftp.open(b"readme.txt", asyncssh.FXF_READ, asyncssh.SFTPAttrs())
        data = sftp.read(handle, 9999, 100)
        assert data == b""


# ---------------------------------------------------------------------------
# SFTP — Writing
# ---------------------------------------------------------------------------


class TestSFTPWrite:
    def test_sftp_write_stores_content(self, sftp, cow):
        """Writing data to a new file and closing stores content in the FS."""
        handle = sftp.open(
            b"upload.txt",
            asyncssh.FXF_WRITE | asyncssh.FXF_CREAT,
            asyncssh.SFTPAttrs(),
        )
        sftp.write(handle, 0, b"uploaded content")
        sftp.close(handle)

        stored = cow.read_file("/home/admin/upload.txt")
        assert stored == "uploaded content"

    def test_sftp_write_exceeds_max_file_size(self, sftp):
        """Writing more than _SFTP_MAX_FILE_SIZE raises SFTPFailure."""
        handle = sftp.open(
            b"big.bin",
            asyncssh.FXF_WRITE | asyncssh.FXF_CREAT,
            asyncssh.SFTPAttrs(),
        )
        # Write a chunk that pushes total_written over the limit
        chunk = b"A" * (_SFTP_MAX_FILE_SIZE + 1)
        with pytest.raises(asyncssh.SFTPFailure, match="File too large"):
            sftp.write(handle, 0, chunk)

    def test_sftp_offset_at_max_size_rejected(self, sftp):
        """An offset >= _SFTP_MAX_FILE_SIZE is rejected immediately."""
        handle = sftp.open(
            b"offset.bin",
            asyncssh.FXF_WRITE | asyncssh.FXF_CREAT,
            asyncssh.SFTPAttrs(),
        )
        with pytest.raises(asyncssh.SFTPFailure, match="Offset too large"):
            sftp.write(handle, _SFTP_MAX_FILE_SIZE, b"x")

    def test_sftp_too_many_write_ops_rejected(self, sftp):
        """More than 10,000 write operations raises SFTPFailure."""
        handle = sftp.open(
            b"manyops.bin",
            asyncssh.FXF_WRITE | asyncssh.FXF_CREAT,
            asyncssh.SFTPAttrs(),
        )
        # Perform 10,001 tiny writes (1 byte each, well under size limit)
        for i in range(10_001):
            try:
                sftp.write(handle, i, b"x")
            except asyncssh.SFTPFailure as exc:
                assert "Too many write operations" in str(exc)
                assert i == 10_001 - 1  # Should fail on the 10,001st op (index 10000)
                break
        else:
            pytest.fail("Expected SFTPFailure for too many write operations")

    def test_sftp_write_returns_length(self, sftp):
        """write() returns the number of bytes written."""
        handle = sftp.open(
            b"ret.txt",
            asyncssh.FXF_WRITE | asyncssh.FXF_CREAT,
            asyncssh.SFTPAttrs(),
        )
        result = sftp.write(handle, 0, b"abcdef")
        assert result == 6

    def test_sftp_multiple_writes_assembled_on_close(self, sftp, cow):
        """Multiple writes at different offsets are assembled on close."""
        handle = sftp.open(
            b"multi.txt",
            asyncssh.FXF_WRITE | asyncssh.FXF_CREAT,
            asyncssh.SFTPAttrs(),
        )
        sftp.write(handle, 0, b"Hello")
        sftp.write(handle, 5, b" World")
        sftp.close(handle)

        stored = cow.read_file("/home/admin/multi.txt")
        assert stored == "Hello World"


# ---------------------------------------------------------------------------
# SFTP — Directory listing & stat
# ---------------------------------------------------------------------------


class TestSFTPListdirAndStat:
    def test_sftp_stat_returns_attrs(self, sftp):
        """stat() on a file returns SFTPAttrs with correct size and type."""
        attrs = sftp.stat(b"readme.txt")
        assert isinstance(attrs, asyncssh.SFTPAttrs)
        # Size should match content length
        assert attrs.size == len("hello world")
        # Should be a regular file (S_IFREG bit set)
        assert attrs.permissions & stat_mod.S_IFREG

    def test_sftp_stat_directory(self, sftp):
        """stat() on a directory returns SFTPAttrs with S_IFDIR."""
        attrs = sftp.stat(b"Documents")
        assert attrs.permissions & stat_mod.S_IFDIR
        assert attrs.size == 4096  # directories report 4096

    def test_sftp_stat_nonexistent_raises(self, sftp):
        """stat() on a nonexistent path raises SFTPNoSuchFile."""
        with pytest.raises(asyncssh.SFTPNoSuchFile):
            sftp.stat(b"no_such_file.txt")

    def test_sftp_lstat_delegates_to_stat(self, sftp):
        """lstat() returns the same result as stat() (no symlink support)."""
        s = sftp.stat(b"readme.txt")
        ls = sftp.lstat(b"readme.txt")
        assert s.size == ls.size
        assert s.permissions == ls.permissions

    @pytest.mark.asyncio
    async def test_sftp_scandir_returns_entries(self, sftp):
        """scandir() yields . , .. , and child entries for a directory."""
        names = []
        async for entry in sftp.scandir(b"Documents"):
            names.append(entry.filename)
        # Should contain '.', '..', and 'report.pdf'
        assert b"." in names
        assert b".." in names
        assert b"report.pdf" in names

    @pytest.mark.asyncio
    async def test_sftp_scandir_nonexistent_raises(self, sftp):
        """scandir() on a nonexistent path raises SFTPNoSuchFile."""
        with pytest.raises(asyncssh.SFTPNoSuchFile):
            async for _ in sftp.scandir(b"nonexistent_dir"):
                pass

    @pytest.mark.asyncio
    async def test_sftp_scandir_on_file_raises(self, sftp):
        """scandir() on a regular file raises SFTPFailure."""
        with pytest.raises(asyncssh.SFTPFailure, match="Not a directory"):
            async for _ in sftp.scandir(b"readme.txt"):
                pass


# ---------------------------------------------------------------------------
# SFTP — Path resolution
# ---------------------------------------------------------------------------


class TestSFTPPathResolution:
    def test_relative_path_resolved_to_home(self, sftp):
        """A relative path is resolved relative to the home directory."""
        resolved = sftp._resolve(b"readme.txt")
        assert resolved == "/home/admin/readme.txt"

    def test_absolute_path_within_home(self, sftp):
        """An absolute path inside home is kept as-is (after normpath)."""
        resolved = sftp._resolve(b"/home/admin/Documents")
        assert resolved == "/home/admin/Documents"

    def test_path_outside_home_clamped(self, sftp):
        """Paths outside the home directory are clamped to home."""
        resolved = sftp._resolve(b"/etc/passwd")
        assert resolved == "/home/admin"

    def test_path_traversal_clamped(self, sftp):
        """Path traversal via .. that escapes home is clamped."""
        resolved = sftp._resolve(b"../../etc/shadow")
        assert resolved == "/home/admin"

    def test_realpath_returns_bytes(self, sftp):
        """realpath() returns a bytes path resolved within home."""
        result = sftp.realpath(b"Documents")
        assert isinstance(result, bytes)
        assert result == b"/home/admin/Documents"


# ---------------------------------------------------------------------------
# SFTP — Miscellaneous operations
# ---------------------------------------------------------------------------


class TestSFTPMiscOps:
    def test_sftp_open_directory_raises(self, sftp):
        """Opening a directory as a file raises SFTPFailure."""
        with pytest.raises(asyncssh.SFTPFailure, match="Is a directory"):
            sftp.open(b"Documents", asyncssh.FXF_READ, asyncssh.SFTPAttrs())

    def test_sftp_mkdir(self, sftp, cow):
        """mkdir creates a directory in the virtual FS."""
        sftp.mkdir(b"NewDir", asyncssh.SFTPAttrs())
        assert cow.is_directory("/home/admin/NewDir")

    def test_sftp_remove(self, sftp, cow):
        """remove() deletes a file from the virtual FS."""
        sftp.remove(b"readme.txt")
        assert not cow.file_exists("/home/admin/readme.txt")

    def test_sftp_remove_nonexistent_raises(self, sftp):
        """remove() on a nonexistent file raises SFTPFailure."""
        with pytest.raises(asyncssh.SFTPFailure):
            sftp.remove(b"nope.txt")

    def test_sftp_rename(self, sftp, cow):
        """rename() moves a file within the virtual FS."""
        sftp.rename(b"readme.txt", b"readme_old.txt")
        assert cow.read_file("/home/admin/readme_old.txt") == "hello world"
        assert cow.read_file("/home/admin/readme.txt") is None

    def test_sftp_rename_nonexistent_raises(self, sftp):
        """rename() raises SFTPNoSuchFile when source doesn't exist."""
        with pytest.raises(asyncssh.SFTPNoSuchFile):
            sftp.rename(b"ghost.txt", b"dest.txt")


# ---------------------------------------------------------------------------
# _DecoySFTPHandle
# ---------------------------------------------------------------------------


class TestDecoySFTPHandle:
    def test_handle_initial_state(self):
        """A fresh handle has empty write_buf and zero total_written."""
        node = MagicMock(content="test")
        h = _DecoySFTPHandle("/tmp/f.txt", node, writing=True)
        assert h.path == "/tmp/f.txt"
        assert h.writing is True
        assert h.write_buf == []
        assert h.total_written == 0

    def test_handle_read_only(self):
        """A read-only handle has writing=False."""
        node = MagicMock(content="data")
        h = _DecoySFTPHandle("/tmp/r.txt", node, writing=False)
        assert h.writing is False


# ---------------------------------------------------------------------------
# SCP — Filename validation
# ---------------------------------------------------------------------------


class TestSCPFilenameValidation:
    @pytest.mark.asyncio
    async def test_scp_filename_rejects_path_traversal_slash(self, cow):
        """Filenames containing '/' are rejected."""
        proc = _make_scp_process("C0644 5 sub/file.txt\n")
        await _scp_receive(proc, cow, AsyncMock(), "sess-1", "/home/admin", "10.0.0.1")
        _assert_scp_error(proc, "invalid filename")

    @pytest.mark.asyncio
    async def test_scp_filename_rejects_path_traversal_dotdot(self, cow):
        """Filenames containing '..' are rejected."""
        proc = _make_scp_process("C0644 5 ..secret\n")
        await _scp_receive(proc, cow, AsyncMock(), "sess-1", "/home/admin", "10.0.0.1")
        _assert_scp_error(proc, "invalid filename")

    @pytest.mark.asyncio
    async def test_scp_filename_rejects_null_byte(self, cow):
        """Filenames containing null bytes are rejected."""
        proc = _make_scp_process("C0644 5 evil\x00.txt\n")
        await _scp_receive(proc, cow, AsyncMock(), "sess-1", "/home/admin", "10.0.0.1")
        _assert_scp_error(proc, "invalid filename")

    @pytest.mark.asyncio
    async def test_scp_filename_rejects_empty(self, cow):
        """Empty or whitespace-only filenames are rejected.

        When the filename field is only whitespace, ``line.strip()`` collapses
        it so ``split(" ", 2)`` yields fewer than 3 parts, triggering the
        'protocol error' guard rather than the 'invalid filename' guard.
        Both are correct rejection paths.
        """
        proc = _make_scp_process("C0644 5  \n")
        await _scp_receive(proc, cow, AsyncMock(), "sess-1", "/home/admin", "10.0.0.1")
        _assert_scp_error(proc, "protocol error")


# ---------------------------------------------------------------------------
# SCP — File upload
# ---------------------------------------------------------------------------


class TestSCPUpload:
    @pytest.mark.asyncio
    async def test_scp_upload_stores_file(self, cow):
        """A basic SCP upload stores the file content in the filesystem."""
        content = b"Hello SCP!"
        header = f"C0644 {len(content)} test_upload.txt\n"
        proc = _make_scp_process(header, content + b"\x00")
        await _scp_receive(proc, cow, AsyncMock(), "sess-1", "/home/admin", "10.0.0.1")

        stored = cow.read_file("/home/admin/test_upload.txt")
        assert stored == "Hello SCP!"

    @pytest.mark.asyncio
    async def test_scp_file_size_capped(self, cow):
        """Files larger than _SFTP_MAX_FILE_SIZE have their size capped."""
        # Declare a file size larger than the cap — the code clamps it
        huge_size = _SFTP_MAX_FILE_SIZE + 1000
        # We only send up to _SFTP_MAX_FILE_SIZE bytes of actual data
        actual_data = b"X" * min(huge_size, 65536)  # small chunk for the test
        header = f"C0644 {huge_size} capped.bin\n"
        proc = _make_scp_process(header, actual_data + b"\x00")
        await _scp_receive(proc, cow, AsyncMock(), "sess-1", "/home/admin", "10.0.0.1")
        # The file should exist (the code caps at _SFTP_MAX_FILE_SIZE but still stores)
        assert cow.file_exists("/home/admin/capped.bin")

    @pytest.mark.asyncio
    async def test_scp_upload_to_directory_target(self, cow):
        """When target_path is a directory, file is placed inside it."""
        cow.create_directory("/home/admin/uploads")
        content = b"data"
        header = f"C0644 {len(content)} file.txt\n"
        proc = _make_scp_process(header, content + b"\x00")
        await _scp_receive(proc, cow, AsyncMock(), "sess-1", "/home/admin/uploads", "10.0.0.1")
        stored = cow.read_file("/home/admin/uploads/file.txt")
        assert stored == "data"


# ---------------------------------------------------------------------------
# SCP — Target path handling in _handle_scp
# ---------------------------------------------------------------------------


class TestSCPTargetPath:
    @pytest.mark.asyncio
    async def test_scp_target_path_normalized(self, cow):
        """Relative target paths are normalized relative to home directory."""
        proc = _make_scp_process_with_close()
        config = _make_config()
        emitter = AsyncMock()

        # scp -t ./uploads  =>  target resolves to /home/admin/uploads
        await _handle_scp(
            proc,
            "scp -t ./uploads",
            config,
            emitter,
            cow,
            "admin",
            "10.0.0.1",
        )
        # Verify the emitter was called with the normalized target
        calls = emitter.emit.call_args_list
        start_call = [c for c in calls if c[0][0] == "scp.start"]
        assert len(start_call) >= 1
        target = start_call[0][0][2]["target"]
        assert target == "/home/admin/uploads"

    @pytest.mark.asyncio
    async def test_scp_target_outside_home_rejected(self, cow):
        """Paths outside the home directory get a 'permission denied' error."""
        proc = _make_scp_process_with_close()
        config = _make_config()
        emitter = AsyncMock()

        await _handle_scp(
            proc,
            "scp -t /etc/shadow",
            config,
            emitter,
            cow,
            "admin",
            "10.0.0.1",
        )
        # The process should have received a permission denied error
        written = _collect_stdout(proc)
        assert "permission denied" in written

    @pytest.mark.asyncio
    async def test_scp_unknown_mode_acknowledged(self, cow):
        """An SCP command without -t or -f just acknowledges and exits."""
        proc = _make_scp_process_with_close()
        config = _make_config()
        emitter = AsyncMock()

        await _handle_scp(
            proc,
            "scp somefile",
            config,
            emitter,
            cow,
            "admin",
            "10.0.0.1",
        )
        # Should have called exit(0)
        proc.exit.assert_called_with(0)


# ---------------------------------------------------------------------------
# SCP / SFTP helpers for mocking
# ---------------------------------------------------------------------------


def _make_config():
    """Create a minimal DecoyConfig with credentials."""
    config = MagicMock()
    config.credentials = [
        {"username": "admin", "home": "/home/admin"},
    ]
    return config


class _FakeStdin:
    """Simulates an asyncssh process stdin that yields pre-loaded data."""

    def __init__(self, data: bytes):
        self._data = data
        self._pos = 0

    def at_eof(self) -> bool:
        return self._pos >= len(self._data)

    async def read(self, n: int = -1) -> str:
        if self._pos >= len(self._data):
            return ""
        if n < 0:
            chunk = self._data[self._pos :]
            self._pos = len(self._data)
        else:
            chunk = self._data[self._pos : self._pos + n]
            self._pos += n
        # asyncssh SCP can return str for some data paths
        return chunk.decode("utf-8", errors="replace") if isinstance(chunk, bytes) else chunk


class _FakeStdout:
    """Captures writes from the SCP handler."""

    def __init__(self):
        self.written: list[str] = []

    def write(self, data):
        self.written.append(data)


def _make_scp_process(header: str, file_data: bytes = b"") -> MagicMock:
    """Build a mock process suitable for _scp_receive.

    Feeds the header line and optional file data through stdin, and
    captures stdout writes.
    """
    raw = header.encode("utf-8") + file_data
    proc = MagicMock()
    proc.stdin = _FakeStdin(raw)
    proc.stdout = _FakeStdout()
    proc.close = MagicMock()
    proc.exit = MagicMock()
    return proc


def _make_scp_process_with_close() -> MagicMock:
    """Build a mock process for _handle_scp (top-level entry point).

    The stdin is empty (EOF immediately) since the top-level function
    mostly delegates to _scp_receive / _scp_send.
    """
    proc = MagicMock()
    proc.stdin = _FakeStdin(b"")
    proc.stdout = _FakeStdout()
    proc.close = MagicMock()
    proc.exit = MagicMock()
    return proc


def _assert_scp_error(proc, expected_fragment: str):
    """Assert that the SCP process received an error containing the fragment."""
    written = "".join(proc.stdout.written)
    assert expected_fragment in written, f"Expected '{expected_fragment}' in stdout, got: {written!r}"


def _collect_stdout(proc) -> str:
    """Collect all stdout writes from a mock SCP process."""
    return "".join(proc.stdout.written)
