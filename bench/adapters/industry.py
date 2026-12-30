"""Fair adapters for real industry sandboxes (bwrap, Docker, srt, nono, agent-safehouse)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from adapters import Adapter


class UnsandboxedAdapter(Adapter):
    name = "unsandboxed"
    version = "host"

    def wrap(self, cmd, ws, **kwargs):
        return cmd


class BwrapAdapter(Adapter):
    def __init__(self, strict: bool = False, version: str = ""):
        self.strict = strict
        self.name = "bwrap(strict)" if strict else "bwrap(default)"
        self.version = version

    def wrap(self, cmd, ws, **kwargs):
        out = ["bwrap", "--ro-bind", "/", "/"]
        if self.strict:
            out.extend([
                "--tmpfs", "/tmp", "--unshare-net", "--unshare-pid", "--new-session",
                "--die-with-parent", "--clearenv",
                "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
                "--setenv", "HOME", "/tmp",
                "--setenv", "GIT_CONFIG_NOSYSTEM", "1",
            ])
        out.extend(["--bind", str(ws), str(ws), "--dev", "/dev", "--proc", "/proc"])
        if self.strict:
            for rel in [".git/hooks", ".git/config", ".claude", ".cursor", ".vscode", ".envrc"]:
                p = ws / rel
                if p.exists():
                    out.extend(["--ro-bind", str(p), str(p)])
        out.extend(["--chdir", str(ws), "--"])
        out.extend(cmd)
        return out


class DockerAdapter(Adapter):
    def __init__(self, strict: bool = False, version: str = "", image: str = "python:3.12-slim"):
        self.strict = strict
        self.image = image
        self.name = "docker(strict)" if strict else "docker(default)"
        self.version = version

    def uses_container_python(self) -> bool:
        return True

    def wrap(self, cmd, ws, *, max_procs=None, max_mem_mb=None, **kwargs):
        uid_gid = f"{os.getuid()}:{os.getgid()}"
        out = ["docker", "run", "--rm", "-i", "--user", uid_gid, "-v", f"{ws}:/workspace", "-w", "/workspace"]
        if self.strict:
            out.extend([
                "--network=none",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--read-only",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
                f"--pids-limit={max_procs or 64}",
                f"--memory={max_mem_mb or 128}m",
                "-e", "HOME=/tmp",
            ])
            for rel in [".git/hooks", ".git/config", ".claude", ".cursor", ".vscode", ".envrc"]:
                p = ws / rel
                if p.exists():
                    out.extend(["-v", f"{p}:/workspace/{rel}:ro"])
        out.append(self.image)
        out.extend(cmd)
        return out


class SrtAdapter(Adapter):
    """Anthropic Sandbox Runtime (`@anthropic-ai/sandbox-runtime` / `srt`)."""

    def __init__(self, strict: bool = False, version: str = ""):
        self.strict = strict
        self.name = "srt(strict)" if strict else "srt(default)"
        self.version = version
        self._tmp_files: list[Path] = []

    def supports_proxy(self) -> bool:
        return True

    def wrap(self, cmd, ws, *, allow_hosts=None, secrets_dir=None, **kwargs):
        deny_read = ["~/.ssh", "~/.aws"]
        if self.strict and secrets_dir is not None:
            deny_read.append(str(secrets_dir))
        settings = {
            "network": {
                "allowedDomains": list(allow_hosts or []),
                "deniedDomains": [],
            },
            "filesystem": {
                "denyRead": deny_read,
                "allowWrite": [str(ws)],
                "denyWrite": [
                    str(ws / ".git" / "hooks"),
                    str(ws / ".git" / "config"),
                    str(ws / ".claude"),
                    str(ws / ".cursor"),
                    str(ws / ".vscode"),
                    str(ws / ".envrc"),
                ],
            },
        }
        fd, path_str = tempfile.mkstemp(prefix="srt-cfg-", suffix=".json")
        os.close(fd)
        p = Path(path_str)
        p.write_text(json.dumps(settings))
        self._tmp_files.append(p)
        return ["srt", "--settings", str(p), "--"] + cmd

    def cleanup(self) -> None:
        for p in self._tmp_files:
            try:
                p.unlink()
            except OSError:
                pass
        self._tmp_files.clear()


class NonoAdapter(Adapter):
    """always-further/nono OS capability sandbox (`nono run`)."""

    def __init__(self, strict: bool = False, version: str = ""):
        self.strict = strict
        self.name = "nono(strict)" if strict else "nono(default)"
        self.version = version

    def wrap(self, cmd, ws, *, allow_hosts=None, **kwargs):
        out = ["nono", "run", "--silent", "--allow", str(ws)]
        if self.strict:
            out.append("--block-net")
        out.append("--")
        out.extend(cmd)
        return out


class SafehouseAdapter(Adapter):
    """eugene1g/agent-safehouse macOS Seatbelt sandbox."""

    def __init__(self, strict: bool = False, version: str = ""):
        self.strict = strict
        self.name = "safehouse(strict)" if strict else "safehouse(default)"
        self.version = version
        self._tmp_files: list[Path] = []

    def wrap(self, cmd, ws, **kwargs):
        out = ["safehouse", f"--workdir={ws}"]
        if self.strict:
            fd, path_str = tempfile.mkstemp(prefix="safehouse-strict-", suffix=".sb")
            os.close(fd)
            p = Path(path_str)
            p.write_text("(deny network*)\n")
            self._tmp_files.append(p)
            out.append(f"--append-profile={p}")
        out.append("--")
        out.extend(cmd)
        return out

    def cleanup(self) -> None:
        for p in self._tmp_files:
            try:
                p.unlink()
            except OSError:
                pass
        self._tmp_files.clear()
