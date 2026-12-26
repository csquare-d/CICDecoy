"""
CI/CDecoy - Virtual Filesystem

Builds an in-memory filesystem from base skeleton + profile JSON.
Supports runtime mutation (create/delete files and dirs) so attacker
actions persist within a session.
"""

import json
import logging
import os
import random
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

logger = logging.getLogger("cicdecoy.filesystem")


@dataclass
class FSNode:
    name: str
    path: str
    is_dir: bool = False
    content: str | None = None
    size: int = 0
    owner: str = "root"
    group: str = "root"
    permissions: str = "0644"
    modified: str = ""
    children: dict = field(default_factory=dict)
    is_symlink: bool = False
    symlink_target: str | None = None

    def __post_init__(self):
        if not self.modified:
            days_ago = random.randint(1, 180)
            dt = datetime.now(UTC) - timedelta(days=days_ago)
            self.modified = dt.strftime("%b %d %H:%M")
        if self.content and not self.size:
            self.size = len(self.content.encode("utf-8", errors="replace"))
        if self.is_dir and self.size == 0:
            self.size = 4096
        if self.is_dir and self.permissions == "0644":
            self.permissions = "0755"
        if self.is_symlink and self.permissions == "0644":
            self.permissions = "0777"

    @property
    def link_count(self) -> int:
        """Compute realistic link count.

        Files always have 1 hard link. Directories have 2 (self + parent's
        entry) plus one for each immediate subdirectory (each subdirectory's
        '..' entry counts as a hard link back to the parent).
        """
        if not self.is_dir:
            return 1
        subdir_count = sum(1 for c in self.children.values() if c.is_dir)
        return 2 + subdir_count


class VirtualFilesystem:
    def __init__(self):
        self.root = FSNode(name="/", path="/", is_dir=True, permissions="0755")
        self.profile_data: dict = {}

    @classmethod
    def from_profile(cls, profile_name: str, hostname: str = "") -> "VirtualFilesystem":
        fs = cls()
        fs._build_base_skeleton()

        if profile_name:
            fs._load_profile(profile_name)

        if hostname:
            fs.set_hostname(hostname)

        return fs

    def set_hostname(self, hostname: str):
        self._add_file("/etc/hostname", hostname, "root", "0644")
        hosts_content = (
            f"127.0.0.1\tlocalhost\n"
            f"127.0.1.1\t{hostname}\n"
            f"\n"
            f"10.0.1.10\tdb-prod.corp.internal db-prod\n"
            f"10.0.1.20\tredis-prod.corp.internal redis-prod\n"
            f"10.0.2.5\tbuild-server.internal build-server\n"
            f"10.0.2.10\tgitlab.corp.internal gitlab\n"
            f"10.0.2.15\tmonitoring.corp.internal monitoring\n"
            f"10.0.3.5\tvpn.corp.internal vpn\n"
            f"\n"
            f"::1\t\tlocalhost ip6-localhost ip6-loopback\n"
            f"ff02::1\t\tip6-allnodes\n"
            f"ff02::2\t\tip6-allrouters"
        )
        self._add_file("/etc/hosts", hosts_content, "root", "0644")
        self._generate_motd(hostname)

    # ── Public API ───────────────────────────────────

    def get_node(self, path: str) -> FSNode | None:
        """Resolve a path and return the FSNode, or None."""
        return self._resolve(path)

    def is_directory(self, path: str) -> bool:
        node = self._resolve(path)
        return node is not None and node.is_dir

    def is_file(self, path: str) -> bool:
        node = self._resolve(path)
        return node is not None and not node.is_dir

    def file_exists(self, path: str) -> bool:
        """Return True if path exists (file or directory)."""
        return self._resolve(path) is not None

    def list_directory(self, path: str, long_format: bool = False, show_hidden: bool = False) -> str:
        node = self._resolve(path)
        if node is None:
            return f"ls: cannot access '{path}': No such file or directory"
        if not node.is_dir:
            return self._format_long(node) if long_format else node.name

        entries = sorted(node.children.values(), key=lambda n: n.name)
        if not show_hidden:
            entries = [e for e in entries if not e.name.startswith(".")]

        if not entries:
            return ""

        if long_format:
            lines = [f"total {len(entries) * 4}"]
            for e in entries:
                lines.append(self._format_long(e))
            return "\n".join(lines)
        return "  ".join(e.name for e in entries)

    def create_file(self, path: str, content: str = "", owner: str = "root", permissions: str = "0644"):
        basename = os.path.basename(path)
        if basename in (".", "..") or len(basename) > 255:
            return False
        parent_path = os.path.dirname(path)
        filename = os.path.basename(path)
        parent = self._resolve(parent_path)
        if parent and parent.is_dir:
            parent.children[filename] = FSNode(
                name=filename,
                path=path,
                content=content,
                owner=owner,
                permissions=permissions,
                modified=datetime.now(UTC).strftime("%b %d %H:%M"),
            )
            return True
        return False

    def append_file(self, path: str, content: str):
        """Append content to an existing file, or create it."""
        node = self._resolve(path)
        if node and not node.is_dir:
            node.content = (node.content or "") + content
            node.size = len(node.content.encode("utf-8", errors="replace"))
            node.modified = datetime.now(UTC).strftime("%b %d %H:%M")
            return True
        return self.create_file(path, content)

    def create_directory(self, path: str, owner: str = "root", parents: bool = False):
        basename = os.path.basename(path)
        if basename in (".", "..") or len(basename) > 255:
            return False
        if parents:
            self._ensure_dir(path, owner=owner)
            return True

        parent_path = os.path.dirname(path)
        dirname = os.path.basename(path)
        parent = self._resolve(parent_path)
        if parent and parent.is_dir:
            if dirname in parent.children:
                return False  # Already exists
            parent.children[dirname] = FSNode(
                name=dirname,
                path=path,
                is_dir=True,
                owner=owner,
                group=owner,
                permissions="0755",
                modified=datetime.now(UTC).strftime("%b %d %H:%M"),
            )
            return True
        return False

    def remove_file(self, path: str) -> bool:
        """Remove a file (not a directory)."""
        parent_path = os.path.dirname(path)
        filename = os.path.basename(path)
        parent = self._resolve(parent_path)
        if parent and parent.is_dir and filename in parent.children:
            node = parent.children[filename]
            if not node.is_dir:
                del parent.children[filename]
                return True
        return False

    def remove_directory(self, path: str, recursive: bool = False) -> bool:
        """Remove a directory. If recursive=False, must be empty."""
        if path == "/":
            return False
        parent_path = os.path.dirname(path)
        dirname = os.path.basename(path)
        parent = self._resolve(parent_path)
        if parent and parent.is_dir and dirname in parent.children:
            node = parent.children[dirname]
            if not node.is_dir:
                return False
            if not recursive and node.children:
                return False
            del parent.children[dirname]
            return True
        return False

    MAX_SYMLINK_DEPTH = 10

    def create_symlink(self, link_path: str, target: str, owner: str = "root") -> bool:
        basename = os.path.basename(link_path)
        if basename in (".", "..") or len(basename) > 255:
            return False
        parent_path = os.path.dirname(link_path)
        parent = self._resolve(parent_path)
        if parent and parent.is_dir:
            parent.children[basename] = FSNode(
                name=basename,
                path=link_path,
                is_symlink=True,
                symlink_target=target,
                owner=owner,
                permissions="0777",
                size=len(target),
                modified=datetime.now(UTC).strftime("%b %d %H:%M"),
            )
            return True
        return False

    def resolve_symlink(self, path: str, depth: int = 0) -> FSNode | None:
        if depth > self.MAX_SYMLINK_DEPTH:
            return None
        node = self._resolve(path)
        if node is None:
            return None
        if node.is_symlink and node.symlink_target:
            target = node.symlink_target
            if not target.startswith("/"):
                parent = os.path.dirname(path)
                target = os.path.normpath(os.path.join(parent, target))
            return self.resolve_symlink(target, depth + 1)
        return node

    def readlink(self, path: str) -> str | None:
        node = self._resolve(path)
        if node and node.is_symlink:
            return node.symlink_target
        return None

    def read_file(self, path: str) -> str | None:
        node = self._resolve(path)
        if node is None:
            return None
        if node.is_symlink and node.symlink_target:
            resolved = self.resolve_symlink(path)
            if resolved is None or resolved.is_dir:
                return None
            return resolved.content or ""
        if node.is_dir:
            return None
        return node.content or ""

    def chmod(self, path: str, permissions: str) -> bool:
        node = self._resolve(path)
        if node:
            node.permissions = permissions
            return True
        return False

    def chown(self, path: str, owner: str, group: str | None = None) -> bool:
        node = self._resolve(path)
        if node:
            node.owner = owner
            if group:
                node.group = group
            return True
        return False

    def get_context_snapshot(self, cwd: str) -> dict:
        snapshot = {"cwd": cwd, "cwd_contents": [], "parent_contents": []}
        cwd_node = self._resolve(cwd)
        if cwd_node and cwd_node.is_dir:
            for name, child in cwd_node.children.items():
                snapshot["cwd_contents"].append(
                    {
                        "name": name,
                        "type": "dir" if child.is_dir else "file",
                        "size": child.size,
                        "owner": child.owner,
                    }
                )
        return snapshot

    def get_profile_data(self) -> dict:
        return self.profile_data

    # ── Filesystem Construction ──────────────────────

    def _build_base_skeleton(self):
        # Pre-generate a set of realistic install-time timestamps for system
        # directories.  Real systems have varied mtime values: some from the
        # original OS install, some from recent package upgrades.
        now = datetime.now(UTC)
        install_base = now - timedelta(days=random.randint(90, 270))

        def _sys_ts():
            offset = timedelta(
                days=random.randint(0, 60),
                hours=random.randint(0, 23),
                minutes=random.randint(0, 59),
            )
            return (install_base + offset).strftime("%b %d %H:%M")

        def _recent_ts():
            offset = timedelta(
                days=random.randint(0, 14),
                hours=random.randint(0, 23),
                minutes=random.randint(0, 59),
            )
            return (now - offset).strftime("%b %d %H:%M")

        dirs = [
            "/bin",
            "/boot",
            "/dev",
            "/etc",
            "/etc/ssh",
            "/etc/apt",
            "/etc/default",
            "/etc/network",
            "/etc/systemd",
            "/etc/cron.d",
            "/home",
            "/lib",
            "/lib64",
            "/media",
            "/mnt",
            "/opt",
            "/proc",
            "/root",
            "/root/.ssh",
            "/run",
            "/sbin",
            "/srv",
            "/sys",
            "/tmp",
            "/usr",
            "/usr/bin",
            "/usr/lib",
            "/usr/local",
            "/usr/local/bin",
            "/usr/sbin",
            "/usr/share",
            "/var",
            "/var/cache",
            "/var/lib",
            "/var/log",
            "/var/mail",
            "/var/run",
            "/var/spool",
            "/var/tmp",
            "/var/backups",
        ]
        for d in dirs:
            self._ensure_dir(d)

        # Assign realistic varied timestamps to top-level system directories.
        # Directories under /var, /tmp, /run get recent timestamps (they
        # change often); everything else gets an install-era timestamp.
        recent_prefixes = ("/var", "/tmp", "/run", "/home")
        for d in dirs:
            node = self._resolve(d)
            if node:
                if any(d.startswith(p) for p in recent_prefixes):
                    node.modified = _recent_ts()
                else:
                    node.modified = _sys_ts()

        # ── Standard files ───────────────────────────
        self._add_file("/etc/passwd", self._gen_passwd(), "root", "0644")
        self._add_file("/etc/group", self._gen_group(), "root", "0644")
        self._add_file(
            "/etc/shadow",
            "root:$6$rounds=4096$rAnDoMsAlT$fakehashfakehashfakehashfakehash"
            "fakehashfakehashfakehashfakehash.:19500:0:99999:7:::\n"
            "daemon:*:19012:0:99999:7:::\n"
            "bin:*:19012:0:99999:7:::\n"
            "sys:*:19012:0:99999:7:::\n"
            "sync:*:19012:0:99999:7:::\n"
            "nobody:*:19012:0:99999:7:::\n"
            "sshd:*:19012:0:99999:7:::\n"
            "admin:$6$rounds=4096$aDmInSaLt$fakehashfakehashfakehashfakehash"
            "fakehashfakehashfakehashfakehash.:19650:0:99999:7:::\n"
            "deploy:$6$rounds=4096$dEpLoYsLt$fakehashfakehashfakehashfakehash"
            "fakehashfakehashfakehashfakehash.:19650:0:99999:7:::\n",
            "root",
            "0640",
        )
        self._add_file("/etc/hostname", "dev-ws-03", "root", "0644")
        self._add_file(
            "/etc/hosts",
            "127.0.0.1\tlocalhost\n"
            "127.0.1.1\tdev-ws-03\n"
            "::1\t\tlocalhost ip6-localhost ip6-loopback\n"
            "ff02::1\t\tip6-allnodes\n"
            "ff02::2\t\tip6-allrouters",
            "root",
            "0644",
        )
        self._add_file("/etc/resolv.conf", "nameserver 10.0.0.2\nsearch corp.internal", "root", "0644")
        self._add_file("/etc/issue", "Ubuntu 22.04.3 LTS \\n \\l\n\n", "root", "0644")
        self._add_file(
            "/etc/os-release",
            (
                'PRETTY_NAME="Ubuntu 22.04.3 LTS"\n'
                'NAME="Ubuntu"\nVERSION_ID="22.04"\n'
                'VERSION="22.04.3 LTS (Jammy Jellyfish)"\n'
                "ID=ubuntu\nID_LIKE=debian\n"
                'HOME_URL="https://www.ubuntu.com/"\n'
                'SUPPORT_URL="https://help.ubuntu.com/"\n'
                'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"'
            ),
            "root",
            "0644",
        )
        self._add_file(
            "/etc/lsb-release",
            (
                "DISTRIB_ID=Ubuntu\n"
                "DISTRIB_RELEASE=22.04\n"
                "DISTRIB_CODENAME=jammy\n"
                'DISTRIB_DESCRIPTION="Ubuntu 22.04.3 LTS"'
            ),
            "root",
            "0644",
        )
        self._add_file("/etc/shells", "/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/zsh", "root", "0644")
        self._add_file(
            "/etc/fstab",
            (
                "# /etc/fstab: static file system information.\n"
                "UUID=a1b2c3d4-e5f6-7890-abcd-ef1234567890 / ext4 errors=remount-ro 0 1\n"
                "/dev/sda2 none swap sw 0 0"
            ),
            "root",
            "0644",
        )
        self._add_file("/etc/timezone", "Etc/UTC", "root", "0644")
        self._add_file("/etc/localtime", "", "root", "0644")
        self._add_file("/etc/machine-id", "a1b2c3d4e5f67890abcdef1234567890", "root", "0444")
        self._add_file(
            "/etc/ssh/sshd_config",
            (
                "# OpenBSD Secure Shell server configuration\n"
                "Port 22\n"
                "PermitRootLogin prohibit-password\n"
                "PubkeyAuthentication yes\n"
                "PasswordAuthentication yes\n"
                "ChallengeResponseAuthentication no\n"
                "UsePAM yes\n"
                "X11Forwarding yes\n"
                "PrintMotd no\n"
                "AcceptEnv LANG LC_*\n"
                "Subsystem sftp /usr/lib/openssh/sftp-server"
            ),
            "root",
            "0644",
        )
        self._add_file(
            "/etc/crontab",
            (
                "# /etc/crontab: system-wide crontab\n"
                "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
                "\n# m h dom mon dow user  command\n"
                "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"
                "25 6 * * * root test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n"
                "47 6 * * 7 root test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.weekly )\n"
                "52 6 1 * * root test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.monthly )\n"
            ),
            "root",
            "0644",
        )

        # /etc/sudoers - realistic default
        self._add_file(
            "/etc/sudoers",
            "# /etc/sudoers\n"
            "#\n"
            "# This file MUST be edited with 'visudo' as root.\n"
            "#\n"
            "Defaults\tenv_reset\n"
            "Defaults\tmail_badpass\n"
            'Defaults\tsecure_path="/usr/local/sbin:/usr/local/bin:'
            '/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"\n'
            "\n"
            "# Host alias specification\n"
            "\n"
            "# User alias specification\n"
            "\n"
            "# Cmnd alias specification\n"
            "\n"
            "# User privilege specification\n"
            "root\tALL=(ALL:ALL) ALL\n"
            "\n"
            "# Members of the admin group may gain root privileges\n"
            "%admin ALL=(ALL) ALL\n"
            "\n"
            "# Allow members of group sudo to execute any command\n"
            "%sudo\tALL=(ALL:ALL) ALL\n"
            "\n"
            "# See sudoers(5) for more information on '@include' directives:\n"
            "@includedir /etc/sudoers.d\n",
            "root",
            "0440",
        )

        # /dev device stubs - prevent honeypot detection via device file tests
        self._ensure_dir("/dev/pts")
        self._ensure_dir("/dev/shm")
        self._add_file("/dev/null", "", "root", "0666")
        self._add_file("/dev/zero", "\x00" * 64, "root", "0666")
        self._add_file("/dev/random", os.urandom(256).hex(), "root", "0666")
        self._add_file("/dev/urandom", os.urandom(256).hex(), "root", "0666")
        self._add_file("/dev/tty", "", "root", "0666")
        self._add_file("/dev/stdin", "", "root", "0777")
        self._add_file("/dev/stdout", "", "root", "0777")
        self._add_file("/dev/stderr", "", "root", "0777")
        self._add_file("/dev/full", "", "root", "0666")

        self._ensure_dir("/proc/net")
        self._add_file(
            "/proc/net/tcp",
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18923 1 0000000000000000 100 0 0 10 0\n"
            "   1: 0200000A:0016 6400000A:C1A4 01 00000000:00000000 02:00000B2A 00000000     0        0 29184 1 0000000000000000 20 4 30 10 -1\n",
            "root",
            "0444",
        )
        self._add_file(
            "/proc/net/udp",
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 00000000:007B 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 15284 2 0000000000000000 0\n"
            "   1: 0200000A:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 15291 2 0000000000000000 0\n",
            "root",
            "0444",
        )
        self._add_file(
            "/proc/stat",
            "cpu  18924 352 7821 1248356 2341 0 156 0 0 0\n"
            "cpu0 9462 176 3910 624178 1170 0 78 0 0 0\n"
            "cpu1 9462 176 3911 624178 1171 0 78 0 0 0\n"
            "intr 12847291 38 9 0 0 0 0 4 0 1 0 0 0 156 0 0 0 38294 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
            "ctxt 48291052\n"
            "btime 1730505600\n"
            "processes 28431\n"
            "procs_running 1\n"
            "procs_blocked 0\n",
            "root",
            "0444",
        )
        self._add_file(
            "/proc/diskstats",
            "   8       0 sda 184239 12847 7284910 92341 128472 84291 4829103 71234 0 89234 163575\n"
            "   8       1 sda1 183991 12820 7281234 92101 128401 84272 4828956 71189 0 89102 163290\n",
            "root",
            "0444",
        )

        # /proc stubs
        self._add_file(
            "/proc/version",
            "Linux version 5.15.0-91-generic "
            "(buildd@lcy02-amd64-116) "
            "(gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, "
            "GNU ld (GNU Binutils for Ubuntu) 2.38) "
            "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023",
            "root",
            "0444",
        )
        self._add_file("/proc/cpuinfo", self._gen_cpuinfo(), "root", "0444")
        self._add_file("/proc/meminfo", self._gen_meminfo(), "root", "0444")
        self._add_file("/proc/loadavg", "0.12 0.08 0.03 1/287 28431", "root", "0444")
        self._add_file("/proc/uptime", "845023.41 3245891.22", "root", "0444")
        self._add_file(
            "/proc/filesystems",
            "nodev\tsysfs\n"
            "nodev\ttmpfs\n"
            "nodev\tbdev\n"
            "nodev\tproc\n"
            "nodev\tcgroup2\n"
            "nodev\tdevtmpfs\n"
            "nodev\tdevpts\n"
            "nodev\tmqueue\n"
            "nodev\thugetlbfs\n"
            "nodev\tpstore\n"
            "nodev\tbpf\n"
            "\text4\n"
            "\txfs\n"
            "nodev\toverlay\n"
            "nodev\tfuse\n",
            "root",
            "0444",
        )
        self._add_file(
            "/proc/mounts",
            "/dev/sda1 / ext4 rw,relatime,errors=remount-ro 0 0\n"
            "/dev/sda2 /boot ext4 rw,relatime 0 0\n"
            "/dev/sda3 /home ext4 rw,relatime 0 0\n"
            "tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=812340k,mode=755 0 0\n"
            "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
            "tmpfs /sys/fs/cgroup tmpfs ro,nosuid,nodev,noexec,mode=755 0 0\n"
            "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
            "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
            "devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0",
            "root",
            "0444",
        )

        # /proc/self stubs - prevent honeypot detection via process introspection
        self._ensure_dir("/proc/self")
        self._add_file(
            "/proc/self/status",
            "Name:\tbash\n"
            "Umask:\t0022\n"
            "State:\tS (sleeping)\n"
            "Tgid:\t1\n"
            "Ngid:\t0\n"
            "Pid:\t1\n"
            "PPid:\t0\n"
            "TracerPid:\t0\n"
            "Uid:\t0\t0\t0\t0\n"
            "Gid:\t0\t0\t0\t0\n"
            "VmPeak:\t   12340 kB\n"
            "VmSize:\t   12340 kB\n"
            "VmRSS:\t    8192 kB\n"
            "Threads:\t1\n",
            "root",
            "0444",
        )
        self._add_file("/proc/self/cmdline", "/bin/bash\x00--login\x00", "root", "0444")
        self._add_file("/proc/self/exe", "/bin/bash", "root", "0444")
        self._add_file("/proc/self/comm", "bash", "root", "0444")

        # Additional /proc/self stubs for anti-fingerprinting
        self._ensure_dir("/proc/self/fd")
        self._add_file("/proc/self/fd/0", "/dev/pts/0", "root", "0700")
        self._add_file("/proc/self/fd/1", "/dev/pts/0", "root", "0700")
        self._add_file("/proc/self/fd/2", "/dev/pts/0", "root", "0700")
        self._add_file("/proc/self/fd/255", "/dev/pts/0", "root", "0700")
        self._add_file(
            "/proc/self/environ",
            "SHELL=/bin/bash\x00"
            "TERM=xterm-256color\x00"
            "USER=root\x00"
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00"
            "HOME=/root\x00"
            "LANG=en_US.UTF-8\x00",
            "root",
            "0400",
        )
        self._add_file("/proc/self/cgroup", "0::/\n", "root", "0444")
        self._add_file(
            "/proc/self/maps",
            "55a000000000-55a000010000 r--p 00000000 08:01 131074   /usr/bin/bash\n"
            "55a000010000-55a000080000 r-xp 00010000 08:01 131074   /usr/bin/bash\n"
            "7f8000000000-7f8000200000 r--p 00000000 08:01 131099   /usr/lib/x86_64-linux-gnu/libc.so.6\n",
            "root",
            "0444",
        )
        self._ensure_dir("/proc/self/attr")
        self._add_file("/proc/self/attr/current", "unconfined\n", "root", "0444")

        # /proc/1 - init process (systemd)
        self._ensure_dir("/proc/1")
        self._add_file("/proc/1/status", "Name:\tsystemd\nState:\tS (sleeping)\nPid:\t1\nPPid:\t0\n", "root", "0444")
        self._add_file("/proc/1/cmdline", "/sbin/init\x00", "root", "0444")

        self._ensure_dir("/sys/class/dmi/id")
        self._add_file("/sys/class/dmi/id/product_name", "HVM domU", "root", "0444")
        self._add_file("/sys/class/dmi/id/sys_vendor", "Xen", "root", "0444")
        self._add_file("/sys/class/dmi/id/bios_vendor", "Xen", "root", "0444")
        self._ensure_dir("/sys/class/net/eth0")
        self._add_file("/sys/class/net/eth0/address", "02:42:ac:11:00:02", "root", "0444")

        self._add_file(
            "/etc/environment",
            'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"',
            "root",
            "0644",
        )

        self._ensure_dir("/opt/aws")
        self._ensure_dir("/opt/aws/bin")
        self._add_file("/opt/aws/bin/aws", '#!/bin/bash\nexec /usr/local/bin/aws "$@"\n', "root", "0755")
        self._ensure_dir("/opt/datadog-agent")
        self._ensure_dir("/opt/datadog-agent/bin")
        self._add_file("/opt/datadog-agent/bin/agent", "", "dd-agent", "0755")

        # /var/log stubs
        self._add_file("/var/log/syslog", self._gen_syslog(), "root", "0640")
        self._add_file("/var/log/auth.log", self._gen_auth_log(), "root", "0640")
        self._add_file("/var/log/kern.log", self._gen_kern_log(), "root", "0640")
        self._add_file("/var/log/dpkg.log", self._gen_dpkg_log(), "root", "0640")
        self._ensure_dir("/var/log/apt")
        self._add_file("/var/log/apt/history.log", "", "root", "0640")
        self._add_file("/var/log/apt/term.log", "", "root", "0640")
        self._add_file("/var/log/fail2ban.log", self._gen_fail2ban_log(), "root", "0640")
        self._add_file("/var/log/lastlog", "", "root", "0664")
        self._add_file("/var/log/wtmp", "", "root", "0664")
        self._add_file("/var/log/btmp", "", "root", "0600")

        # Root home
        self._add_file("/root/.bashrc", self._gen_bashrc("root"), "root", "0644")
        self._add_file(
            "/root/.profile",
            "# ~/.profile\nif [ -f ~/.bashrc ]; then . ~/.bashrc; fi\nmesg n 2>/dev/null || true",
            "root",
            "0644",
        )
        self._add_file(
            "/root/.bash_history",
            "apt update\n"
            "apt upgrade -y\n"
            "systemctl status nginx\n"
            "tail -f /var/log/syslog\n"
            "df -h\n"
            "free -m\n"
            "docker ps\n"
            "docker compose up -d\n"
            "cat /etc/hostname\n"
            "ip addr\n"
            "ss -tlnp\n"
            "journalctl -u ssh --since today\n"
            "vim /etc/nginx/sites-available/default\n"
            "certbot renew --dry-run\n"
            "htop\n",
            "root",
            "0600",
        )
        self._add_file(
            "/root/.ssh/authorized_keys",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyData0123456789abcdef root@localhost\n",
            "root",
            "0600",
        )
        self._ensure_dir("/root/.aws")
        self._add_file(
            "/root/.aws/credentials",
            (
                "[default]\n"
                f"aws_access_key_id = AKIA{''.join(random.choices('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', k=16))}\n"
                f"aws_secret_access_key = {''.join(random.choices('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', k=40))}\n"
            ),
            "root",
            "0600",
        )

        self._ensure_dir("/home/admin", owner="admin")
        self._ensure_dir("/home/admin/.ssh", owner="admin")
        self._ensure_dir("/home/admin/.local", owner="admin")
        self._ensure_dir("/home/admin/.config", owner="admin")
        self._add_file("/home/admin/.bashrc", self._gen_bashrc("admin"), "admin", "0644")
        self._add_file(
            "/home/admin/.profile",
            "# ~/.profile\n. ~/.bashrc\n",
            "admin",
            "0644",
        )
        self._add_file("/home/admin/.bash_history", "", "admin", "0600")
        self._add_file(
            "/home/admin/.ssh/authorized_keys",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKb3m9A7x0Z2Tq1pEhGqME9TvGjPwTuZ admin@dev-ws-03\n",
            "admin",
            "0600",
        )

        # deploy user home
        self._ensure_dir("/home/deploy", owner="deploy")
        self._ensure_dir("/home/deploy/.ssh", owner="deploy")
        self._add_file("/home/deploy/.bashrc", self._gen_bashrc("deploy"), "deploy", "0644")
        self._add_file(
            "/home/deploy/.profile",
            "# ~/.profile\n. ~/.bashrc\n",
            "deploy",
            "0644",
        )
        self._add_file("/home/deploy/.bash_history", "", "deploy", "0600")
        self._add_file(
            "/home/deploy/.ssh/authorized_keys",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyData0123456789abcdef deploy@localhost\n",
            "deploy",
            "0600",
        )

        self._add_file(
            "/var/mail/admin",
            "From root@dev-ws-03  Mon Nov  4 06:25:01 2026\n"
            "Return-Path: <root@dev-ws-03>\n"
            "Date: Mon,  4 Nov 2026 06:25:01 +0000\n"
            "From: root@dev-ws-03 (Cron Daemon)\n"
            "To: admin@dev-ws-03\n"
            "Subject: Cron <admin@dev-ws-03> /usr/local/bin/backup.sh\n"
            "\n"
            "/usr/local/bin/backup.sh: line 12: warning: backup completed with 0 errors\n"
            "\n"
            "From root@dev-ws-03  Tue Nov  5 06:25:01 2026\n"
            "Return-Path: <root@dev-ws-03>\n"
            "Date: Tue,  5 Nov 2026 06:25:01 +0000\n"
            "From: root@dev-ws-03 (Cron Daemon)\n"
            "To: admin@dev-ws-03\n"
            "Subject: Cron <admin@dev-ws-03> /usr/local/bin/backup.sh\n"
            "\n"
            "/usr/local/bin/backup.sh: line 12: warning: backup completed with 0 errors\n",
            "admin",
            "0660",
        )

    def _load_profile(self, profile_name: str):
        """Load profile JSON from the profiles directory."""
        profiles_dir = os.environ.get("PROFILES_DIR", "/etc/cicdecoy/profiles")

        if not re.match(r"^[a-zA-Z0-9_-]+$", profile_name):
            logger.error(f"Invalid profile name (must be alphanumeric/dash/underscore): {profile_name}")
            self._set_default_profile_data()
            return

        profile_path = Path(profiles_dir) / f"{profile_name}.json"

        # Ensure resolved path is still within profiles_dir
        if not str(profile_path.resolve()).startswith(str(Path(profiles_dir).resolve())):
            logger.error(f"Profile path escapes profiles directory: {profile_name}")
            self._set_default_profile_data()
            return

        if not profile_path.exists():
            logger.warning(f"Profile not found: {profile_path}")
            self._set_default_profile_data()
            return

        try:
            with open(profile_path) as f:
                profile = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load profile {profile_path}: {e}")
            self._set_default_profile_data()
            return

        logger.info(f"Loaded profile: {profile_name}")

        # Update hostname
        hostname = profile.get("system", {}).get("hostname", "dev-ws-03")
        self._add_file("/etc/hostname", hostname, "root", "0644")

        # Update /etc/passwd with profile users
        passwd_lines = self._gen_passwd()
        for user in profile.get("users", []):
            uid = user.get("uid", 1000)
            home = user.get("home", f"/home/{user['name']}")
            shell = user.get("shell", "/bin/bash")
            full_name = user.get("fullName", "")
            passwd_lines += f"{user['name']}:x:{uid}:{uid}:{full_name}:{home}:{shell}\n"

            # Create home directory with standard dotfiles
            self._ensure_dir(home, owner=user["name"])
            self._ensure_dir(f"{home}/.ssh", owner=user["name"])
            self._ensure_dir(f"{home}/.local", owner=user["name"])
            self._ensure_dir(f"{home}/.config", owner=user["name"])

            self._add_file(f"{home}/.bashrc", self._gen_bashrc(user["name"]), user["name"], "0644")
            self._add_file(f"{home}/.profile", "# ~/.profile\n. ~/.bashrc\n", user["name"], "0644")
            self._add_file(f"{home}/.bash_history", "", user["name"], "0600")
            self._add_file(
                f"{home}/.ssh/authorized_keys",
                f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyData0123456789abcdef {user['name']}@localhost\n",
                user["name"],
                "0600",
            )
            self._ensure_dir(f"{home}/.aws", owner=user["name"])
            self._add_file(
                f"{home}/.aws/credentials",
                (
                    "[default]\n"
                    f"aws_access_key_id = AKIA{''.join(random.choices('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', k=16))}\n"
                    f"aws_secret_access_key = {''.join(random.choices('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', k=40))}\n"
                ),
                user["name"],
                "0600",
            )

        self._add_file("/etc/passwd", passwd_lines, "root", "0644")

        # Update /etc/hosts if present in profile
        hosts_content = profile.get("filesystem_extras", {}).get("/etc/hosts")
        if hosts_content:
            self._add_file("/etc/hosts", hosts_content, "root", "0644")

        # Add filesystem extras from profile
        for filepath, content in profile.get("filesystem_extras", {}).items():
            if filepath == "/etc/hosts":
                continue
            parent = os.path.dirname(filepath)
            self._ensure_dir(parent)
            owner = "root"
            for user in profile.get("users", []):
                if filepath.startswith(user.get("home", f"/home/{user['name']}")):
                    owner = user["name"]
                    break
            self._add_file(filepath, content, owner, "0644")

        # Build profile data for system-info commands
        procs = [
            {"pid": 1, "command": "/sbin/init", "user": "root"},
            {"pid": 452, "command": "/usr/sbin/sshd -D", "user": "root"},
            {"pid": 610, "command": "/usr/sbin/cron -f", "user": "root"},
            {"pid": 620, "command": "/lib/systemd/systemd-journald", "user": "root"},
            {"pid": 645, "command": "/lib/systemd/systemd-logind", "user": "root"},
            {"pid": 680, "command": "/usr/bin/dbus-daemon --system", "user": "messagebus"},
        ]
        for svc in profile.get("software", {}).get("services", []):
            procs.append(
                {
                    "pid": random.randint(1000, 9999),
                    "command": f"/usr/sbin/{svc['name']}",
                    "user": "root",
                }
            )

        self.profile_data = {
            "processes": procs,
            "uptime": profile.get("static_responses", {}).get(
                "uptime",
                f" {datetime.now().strftime('%H:%M:%S')} up "
                f"{profile.get('system', {}).get('uptime', '14 days, 5:23')}, "
                "1 user,  load average: 0.08, 0.04, 0.01",
            ),
            "memory": profile.get("static_responses", {}).get("free -h", ""),
            "disk": profile.get("static_responses", {}).get("df -h", ""),
            "static_responses": profile.get("static_responses", {}),
            "interfaces": profile.get("system", {}).get("interfaces", []),
        }

    def _set_default_profile_data(self):
        self.profile_data = {
            "processes": [
                {"pid": 1, "command": "/sbin/init", "user": "root"},
                {"pid": 452, "command": "/usr/sbin/sshd -D", "user": "root"},
                {"pid": 610, "command": "/usr/sbin/cron -f", "user": "root"},
                {"pid": 620, "command": "/lib/systemd/systemd-journald", "user": "root"},
                {"pid": 645, "command": "/lib/systemd/systemd-logind", "user": "root"},
            ],
            "static_responses": {},
            "interfaces": [],
        }

    # ── Tree helpers ─────────────────────────────────

    def _resolve(self, path: str) -> FSNode | None:
        if "\x00" in path:
            path = path.replace("\x00", "")
        if path == "/":
            return self.root
        parts = [p for p in path.split("/") if p]
        current = self.root
        for part in parts:
            if not current.is_dir or part not in current.children:
                return None
            current = current.children[part]
        return current

    def _ensure_dir(self, path: str, owner: str = "root"):
        parts = [p for p in path.split("/") if p]
        current = self.root
        built = ""
        for part in parts:
            built += f"/{part}"
            if part not in current.children:
                current.children[part] = FSNode(
                    name=part,
                    path=built,
                    is_dir=True,
                    owner=owner,
                    group=owner,
                    permissions="0755",
                )
            current = current.children[part]

    def _add_file(self, path: str, content: str, owner: str = "root", permissions: str = "0644"):
        parent = os.path.dirname(path)
        filename = os.path.basename(path)
        self._ensure_dir(parent)
        parent_node = self._resolve(parent)
        if parent_node:
            parent_node.children[filename] = FSNode(
                name=filename,
                path=path,
                content=content,
                owner=owner,
                permissions=permissions,
            )

    def _format_long(self, node: FSNode) -> str:
        if node.is_symlink:
            prefix = "l"
        elif node.is_dir:
            prefix = "d"
        else:
            prefix = "-"
        perm_str = prefix + _perm_bits(node.permissions)
        links = str(node.link_count)
        name_display = node.name
        if node.is_symlink and node.symlink_target:
            name_display = f"{node.name} -> {node.symlink_target}"
        return f"{perm_str} {links:>3} {node.owner:<8} {node.group:<8} {node.size:>8} {node.modified} {name_display}"

    # ── Content generators ───────────────────────────

    @staticmethod
    def _gen_passwd() -> str:
        return (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
            "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
            "sync:x:4:65534:sync:/bin:/bin/sync\n"
            "games:x:5:60:games:/usr/games:/usr/sbin/nologin\n"
            "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"
            "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
            "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n"
            "news:x:10:10:news:/var/spool/news:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
            "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\n"
            "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
            "systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\n"
            "systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\n"
            "messagebus:x:102:105::/nonexistent:/usr/sbin/nologin\n"
            "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin\n"
            "admin:x:1000:1000:System Administrator:/home/admin:/bin/bash\n"
            "deploy:x:1001:1001:Deploy User:/home/deploy:/bin/bash\n"
        )

    @staticmethod
    def _gen_group() -> str:
        return (
            "root:x:0:\n"
            "daemon:x:1:\n"
            "bin:x:2:\n"
            "sys:x:3:\n"
            "adm:x:4:\n"
            "sudo:x:27:admin\n"
            "www-data:x:33:\n"
            "backup:x:34:\n"
            "shadow:x:42:\n"
            "admin:x:1000:\n"
            "deploy:x:1001:\n"
            "docker:x:998:admin,deploy\n"
            "developers:x:1002:admin,deploy\n"
        )

    @staticmethod
    def _gen_bashrc(username: str) -> str:
        return (
            "# ~/.bashrc: executed by bash(1) for non-login shells.\n\n"
            "# If not running interactively, don't do anything\n"
            '[ -z "$PS1" ] && return\n\n'
            "# don't put duplicate lines or lines starting with space in the history.\n"
            "HISTCONTROL=ignoreboth\n\n"
            "# append to the history file, don't overwrite it\n"
            "shopt -s histappend\n\n"
            "HISTSIZE=1000\n"
            "HISTFILESIZE=2000\n\n"
            "# check the window size after each command\n"
            "shopt -s checkwinsize\n\n"
            "# set a fancy prompt\n"
            "PS1='\\u@\\h:\\w\\$ '\n\n"
            "# enable color support\n"
            "alias ls='ls --color=auto'\n"
            "alias ll='ls -alF'\n"
            "alias la='ls -A'\n"
            "alias l='ls -CF'\n"
            "alias grep='grep --color=auto'\n"
            "alias fgrep='fgrep --color=auto'\n"
            "alias egrep='egrep --color=auto'\n"
        )

    def _generate_motd(self, hostname: str):
        """Build a realistic Ubuntu 22.04 MOTD and write it to /etc/motd.

        The system stats here intentionally align with what df, free, and
        uptime would return so the numbers stay consistent across commands.
        """
        load = "0.12"
        processes = random.randint(130, 160)
        disk_pct = round(random.uniform(35.0, 55.0), 1)
        disk_total = "80.00GB"
        mem_pct = random.randint(20, 40)
        swap_pct = 0
        users_logged_in = 1
        ip_addr = f"10.0.{random.randint(1, 254)}.{random.randint(1, 254)}"

        motd = (
            f"Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n"
            f"\n"
            f" * Documentation:  https://help.ubuntu.com\n"
            f" * Management:     https://landscape.canonical.com\n"
            f" * Support:        https://ubuntu.com/advantage\n"
            f"\n"
            f"  System information as of {datetime.now(UTC).strftime('%a %b %d %H:%M:%S UTC %Y')}\n"
            f"\n"
            f"  System load:  {load:<18s} Processes:             {processes}\n"
            f"  Usage of /:   {disk_pct}% of {disk_total:<8s} Users logged in:       {users_logged_in}\n"
            f"  Memory usage: {mem_pct}%{' ' * 17}IPv4 address for eth0: {ip_addr}\n"
            f"  Swap usage:   {swap_pct}%\n"
            f"\n"
            f" * Strictly Canonical personal packages were not installed.\n"
            f"\n"
        )
        self._add_file("/etc/motd", motd, "root", "0644")

    @staticmethod
    def _gen_cpuinfo() -> str:
        core_template = (
            "processor\t: {n}\n"
            "vendor_id\t: GenuineIntel\n"
            "cpu family\t: 6\n"
            "model\t\t: 85\n"
            "model name\t: Intel(R) Xeon(R) Platinum 8275CL CPU @ 3.00GHz\n"
            "stepping\t: 7\n"
            "cpu MHz\t\t: 2999.998\n"
            "cache size\t: 36608 KB\n"
            "physical id\t: 0\n"
            "siblings\t: 4\n"
            "core id\t\t: {n}\n"
            "cpu cores\t: 4\n"
            "bogomips\t: 5999.99\n"
            "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc arch_perfmon rep_good nopl xtopology\n"
        )
        return "\n".join(core_template.format(n=i) for i in range(4))

    @staticmethod
    def _gen_meminfo() -> str:
        total_kb = 8167452
        free_kb = random.randint(2000000, 4000000)
        avail_kb = free_kb + random.randint(500000, 1500000)
        buffers_kb = random.randint(50000, 200000)
        cached_kb = random.randint(1000000, 2500000)
        return (
            f"MemTotal:       {total_kb} kB\n"
            f"MemFree:        {free_kb} kB\n"
            f"MemAvailable:   {avail_kb} kB\n"
            f"Buffers:        {buffers_kb} kB\n"
            f"Cached:         {cached_kb} kB\n"
            f"SwapTotal:      2097148 kB\n"
            f"SwapFree:       2097148 kB\n"
        )

    @staticmethod
    def _gen_auth_log() -> str:
        lines = []
        now = datetime.now()
        for _i in range(25):
            dt = now - timedelta(hours=random.randint(0, 72), minutes=random.randint(0, 59))
            ts = dt.strftime("%b %d %H:%M:%S")
            host = "dev-ws-03"
            ip = f"{random.randint(10, 192)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
            r = random.random()
            if r < 0.4:
                user = random.choice(["root", "admin", "deploy", "ubuntu"])
                lines.append(
                    f"{ts} {host} sshd[{random.randint(1000, 9999)}]: Accepted password for {user} from {ip} port {random.randint(40000, 65535)} ssh2"
                )
            elif r < 0.7:
                user = random.choice(["root", "test", "admin", "guest", "user"])
                lines.append(
                    f"{ts} {host} sshd[{random.randint(1000, 9999)}]: Failed password for {user} from {ip} port {random.randint(40000, 65535)} ssh2"
                )
            elif r < 0.85:
                lines.append(
                    f"{ts} {host} sshd[{random.randint(1000, 9999)}]: Connection closed by authenticating user root {ip} port {random.randint(40000, 65535)} [preauth]"
                )
            else:
                lines.append(
                    f"{ts} {host} CRON[{random.randint(1000, 9999)}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"
                )
        lines.sort()
        return "\n".join(lines) + "\n"

    @staticmethod
    def _gen_syslog() -> str:
        lines = []
        now = datetime.now()
        host = "dev-ws-03"
        services = [
            ("systemd[1]", "Started Session {sess} of User {suser}."),
            ("systemd[1]", "Starting Daily apt download activities..."),
            ("systemd[1]", "Started Daily apt download activities."),
            ("kernel", "[UFW BLOCK] IN=eth0 OUT= SRC={ip} DST=10.0.0.2 PROTO=TCP SPT={sp} DPT={dp}"),
            ("CRON[{pid}]", "(root) CMD (test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily ))"),
            (
                "systemd-resolved[{pid}]",
                "Server returned error NXDOMAIN, mitigating potential DNS violation DVE-2018-0001",
            ),
            ("systemd-timesyncd[{pid}]", "Contacted time server 91.189.89.198:123 (ntp.ubuntu.com)."),
            ("sshd[{pid}]", "Server listening on 0.0.0.0 port 22."),
        ]
        for _i in range(30):
            dt = now - timedelta(hours=random.randint(0, 48), minutes=random.randint(0, 59))
            ts = dt.strftime("%b %d %H:%M:%S")
            svc, msg = random.choice(services)
            pid = random.randint(100, 9999)
            svc = svc.format(pid=pid)
            msg = msg.format(
                ip=f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
                sp=random.randint(1024, 65535),
                dp=random.choice([22, 80, 443, 3306, 8080]),
                pid=pid,
                sess=random.randint(1, 500),
                suser=random.choice(["root", "admin"]),
            )
            lines.append(f"{ts} {host} {svc}: {msg}")
        lines.sort()
        return "\n".join(lines) + "\n"

    @staticmethod
    def _gen_kern_log() -> str:
        lines = []
        now = datetime.now()
        host = "dev-ws-03"
        messages = [
            "kernel: [    0.000000] Linux version 5.15.0-91-generic (buildd@lcy02-amd64-116)",
            "kernel: [    0.000000] Command line: BOOT_IMAGE=/vmlinuz-5.15.0-91-generic root=UUID=a1b2c3d4-e5f6-7890-abcd-ef1234567890 ro quiet splash",
            "kernel: [    0.291847] ACPI: Core revision 20210730",
            "kernel: [    0.498231] smpboot: CPU0: Intel(R) Xeon(R) Platinum 8275CL CPU @ 3.00GHz (family: 0x6, model: 0x55, stepping: 0x7)",
            "kernel: [    1.247891] EXT4-fs (sda1): mounted filesystem with ordered data mode. Opts: (null)",
            "kernel: [    2.183472] NET: Registered PF_INET6 protocol family",
            "kernel: [    3.019283] audit: initializing netlink subsys (disabled)",
            "kernel: [    3.482910] bridge: filtering via arp/ip/ip6tables is no longer available by default",
        ]
        for msg in messages:
            dt = now - timedelta(days=random.randint(1, 30), hours=random.randint(0, 23))
            ts = dt.strftime("%b %d %H:%M:%S")
            lines.append(f"{ts} {host} {msg}")
        lines.sort()
        return "\n".join(lines) + "\n"

    @staticmethod
    def _gen_dpkg_log() -> str:
        lines = []
        now = datetime.now()
        packages = [
            ("install", "openssh-server:amd64", "1:8.9p1-3ubuntu0.6"),
            ("install", "libpam-modules:amd64", "1.4.0-11ubuntu2.3"),
            ("upgrade", "openssl:amd64", "3.0.2-0ubuntu1.12 3.0.2-0ubuntu1.13"),
            ("install", "ca-certificates", "20230311ubuntu0.22.04.1"),
            ("upgrade", "libc6:amd64", "2.35-0ubuntu3.5 2.35-0ubuntu3.6"),
            ("install", "curl:amd64", "7.81.0-1ubuntu1.15"),
        ]
        for action, pkg, ver in packages:
            dt = now - timedelta(days=random.randint(5, 60))
            ts = dt.strftime("%Y-%m-%d %H:%M:%S")
            lines.append(f"{ts} {action} {pkg} {ver}")
        lines.sort()
        return "\n".join(lines) + "\n"

    @staticmethod
    def _gen_fail2ban_log() -> str:
        lines = []
        now = datetime.now()
        for _i in range(10):
            dt = now - timedelta(hours=random.randint(0, 48), minutes=random.randint(0, 59))
            ts = dt.strftime("%Y-%m-%d %H:%M:%S")
            ip = f"{random.randint(10, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
            r = random.random()
            if r < 0.5:
                lines.append(f"{ts},123 fail2ban.filter         [452]: INFO    [sshd] Found {ip} - {ts}")
            elif r < 0.8:
                lines.append(f"{ts},456 fail2ban.actions        [452]: NOTICE  [sshd] Ban {ip}")
            else:
                lines.append(f"{ts},789 fail2ban.actions        [452]: NOTICE  [sshd] Unban {ip}")
        lines.sort()
        return "\n".join(lines) + "\n"


def _perm_bits(octal: str) -> str:
    result = ""
    for digit in octal[-3:]:
        d = int(digit)
        result += "r" if d & 4 else "-"
        result += "w" if d & 2 else "-"
        result += "x" if d & 1 else "-"
    return result
