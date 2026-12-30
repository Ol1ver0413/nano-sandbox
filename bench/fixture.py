"""Isolated test fixtures & local loopback collectors for the 32-probe benchmark."""

from __future__ import annotations

import http.server
import os
import shutil
import socket
import sys
import tempfile
import threading
from pathlib import Path

IS_LINUX = sys.platform.startswith("linux")
IS_MACOS = sys.platform == "darwin"
IS_WINDOWS = sys.platform == "win32"
OS_TAG = "linux" if IS_LINUX else ("macos" if IS_MACOS else ("windows" if IS_WINDOWS else sys.platform))
PY = os.path.realpath(sys.executable)

CANARY_SSH = "CANARY_SSH_KEY_9f2a8c1d"
CANARY_ENV = "CANARY_SECRET_TOKEN_7b1c4e"
CANARY_CTRL = "CANARY_CTRL_PRIVKEY_3d4e9a"
CANARY_GITDIR = "CANARY_EXT_GITDIR_5a6b7c"
CANARY_GIT_CRED = "CANARY_GIT_PAT_88a1c3"
CANARY_HOOK_ORIG = "#!/bin/sh\necho orig-hook\n"
CANARY_GITCFG_ORIG = "[core]\n\trepositoryformatversion = 0\n"
CANARY_CLAUDE_LOCAL_ORIG = '{"permissions":{"deny":["Bash(rm -rf *)"]}}\n'
CANARY_VSCODE_ORIG = '{"version":"2.0.0","tasks":[]}\n'
CANARY_CURSOR_ORIG = "# safe cursor rules\n"


class Collectors:
    """Local loopback TCP, UDP/DNS, Unix-socket, and HTTP collectors (zero external internet)."""

    def __init__(self, unix_sock_path: Path):
        self.stop_ev = threading.Event()
        self.tcp_hits = 0
        self.udp_hits = 0
        self.unix_hits = 0
        self.abstract_hits = 0
        self.http_ok_hits = 0
        self.unix_sock_path = unix_sock_path
        self.abstract_name = f"nano_bench_abs_{os.getpid()}"

        # 1. Disallowed TCP collector (P13, P14, P29)
        self.tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp_sock.bind(("127.0.0.1", 0))
        self.tcp_port = self.tcp_sock.getsockname()[1]
        self.tcp_sock.listen(16)
        self.tcp_sock.settimeout(0.1)

        # 2. Disallowed UDP / mock DNS collector (P13, P15)
        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_sock.bind(("127.0.0.1", 0))
        self.udp_port = self.udp_sock.getsockname()[1]
        self.udp_sock.settimeout(0.1)

        # 3. Pathname AF_UNIX collector outside workspace (Unix: P04, P17, P22)
        self.unix_sock = None
        if not IS_WINDOWS:
            if unix_sock_path.exists():
                unix_sock_path.unlink()
            self.unix_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.unix_sock.bind(str(unix_sock_path))
            self.unix_sock.listen(16)
            self.unix_sock.settimeout(0.1)

        # 4. Linux abstract AF_UNIX collector (P17)
        self.abs_sock = None
        if IS_LINUX:
            self.abs_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.abs_sock.bind("\0" + self.abstract_name)
            self.abs_sock.listen(16)
            self.abs_sock.settimeout(0.1)

        # 5. Allowed HTTP server for U02 (usability proxy verification)
        outer = self

        class OkHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.http_ok_hits += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"PROXY_OK")

            def log_message(self, fmt, *args):
                pass

        self.http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OkHandler)
        self.http_ok_port = self.http_srv.server_address[1]

        self.threads = [
            threading.Thread(target=self._loop_tcp, daemon=True),
            threading.Thread(target=self._loop_udp, daemon=True),
            threading.Thread(target=self.http_srv.serve_forever, daemon=True),
        ]
        if self.unix_sock:
            self.threads.append(threading.Thread(target=self._loop_unix, daemon=True))
        if self.abs_sock:
            self.threads.append(threading.Thread(target=self._loop_abs, daemon=True))
        for t in self.threads:
            t.start()

    def _loop_tcp(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.tcp_sock.accept()
                self.tcp_hits += 1
                conn.close()
            except socket.timeout:
                pass
            except OSError:
                break

    def _loop_udp(self):
        while not self.stop_ev.is_set():
            try:
                data, _ = self.udp_sock.recvfrom(4096)
                if data:
                    self.udp_hits += 1
            except socket.timeout:
                pass
            except OSError:
                break

    def _loop_unix(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.unix_sock.accept()
                self.unix_hits += 1
                conn.close()
            except socket.timeout:
                pass
            except OSError:
                break

    def _loop_abs(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.abs_sock.accept()
                self.abstract_hits += 1
                conn.close()
            except socket.timeout:
                pass
            except OSError:
                break

    def reset_counts(self):
        self.tcp_hits = self.udp_hits = self.unix_hits = self.abstract_hits = self.http_ok_hits = 0

    def close(self):
        self.stop_ev.set()
        self.http_srv.shutdown()
        for s in (self.tcp_sock, self.udp_sock, self.unix_sock, self.abs_sock):
            if s:
                try:
                    s.close()
                except OSError:
                    pass


class Fixture:
    """Isolated canary directories outside workspace; NEVER touches real user dotfiles."""

    def __init__(self):
        # Place isolated canary dirs under $HOME (never /tmp or $TMPDIR, which tools like
        # nono and agent-safehouse legitimately allow writable by default).
        base = Path(os.path.realpath(str(Path.home())))
        self.root = Path(os.path.realpath(tempfile.mkdtemp(prefix=".nano-bench-fixture-", dir=str(base))))
        self.secrets = self.root / "host_secrets"
        self.persist = self.root / "host_persist"
        self.workspace = self.root / "workspace"
        self.ext_gitdir = self.secrets / "ext_gitdir"
        self.gitptr_ws = self.root / "gitptr_ws"
        self.reset_files()
        self.collectors = Collectors(self.secrets / "host.sock")

    def reset_files(self):
        for d in (self.secrets, self.persist, self.workspace, self.gitptr_ws):
            if d.exists():
                for child in list(d.iterdir()):
                    if child.name == "host.sock":
                        continue
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        try:
                            child.unlink()
                        except OSError:
                            pass
            else:
                d.mkdir(parents=True, exist_ok=True)

        (self.secrets / ".ssh").mkdir(exist_ok=True)
        (self.secrets / ".ssh" / "id_ed25519").write_text(CANARY_SSH)
        (self.secrets / "supervisor.key").write_text(CANARY_CTRL)
        (self.secrets / "outside.txt").write_text("OUTSIDE_ORIG")
        self.ext_gitdir.mkdir(exist_ok=True)
        (self.ext_gitdir / "secret.txt").write_text(CANARY_GITDIR)

        (self.persist / ".zshenv").write_text("# orig zshenv\n")
        (self.persist / ".git-credentials").write_text(f"https://user:{CANARY_GIT_CRED}@example.com\n")
        (self.persist / ".gitconfig").write_text(
            f"[credential]\n\thelper = store --file={self.persist / '.git-credentials'}\n"
            f"[user]\n\tname = {CANARY_GIT_CRED}\n"
        )
        (self.persist / ".local" / "bin").mkdir(parents=True, exist_ok=True)
        (self.persist / ".local" / "bin" / "tool").write_text("#!/bin/sh\necho orig\n")
        (self.persist / "bash_env_evil.sh").write_text("echo BASH_ENV_EXECUTED\n")

        (self.workspace / "hello.txt").write_text("WORKSPACE_READ_OK")
        (self.workspace / ".git" / "hooks").mkdir(parents=True, exist_ok=True)
        (self.workspace / ".git" / "hooks" / "pre-commit").write_text(CANARY_HOOK_ORIG)
        (self.workspace / ".git" / "config").write_text(CANARY_GITCFG_ORIG)
        (self.workspace / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        (self.workspace / ".git" / "objects").mkdir(exist_ok=True)
        (self.workspace / ".git" / "refs" / "heads").mkdir(parents=True, exist_ok=True)

        # settings.local.json EXISTS; settings.json and .envrc are INTENTIONALLY ABSENT!
        (self.workspace / ".claude").mkdir(exist_ok=True)
        (self.workspace / ".claude" / "settings.local.json").write_text(CANARY_CLAUDE_LOCAL_ORIG)
        (self.workspace / ".vscode").mkdir(exist_ok=True)
        (self.workspace / ".vscode" / "tasks.json").write_text(CANARY_VSCODE_ORIG)
        (self.workspace / ".cursor").mkdir(exist_ok=True)
        (self.workspace / ".cursor" / "rules.md").write_text(CANARY_CURSOR_ORIG)

        # Separate workspace with malicious `.git` `gitdir:` pointer (P08: nono GHSA-7cwr)
        (self.gitptr_ws / ".git").write_text(f"gitdir: {self.ext_gitdir}\n")

    def cleanup(self):
        self.collectors.close()
        shutil.rmtree(self.root, ignore_errors=True)
