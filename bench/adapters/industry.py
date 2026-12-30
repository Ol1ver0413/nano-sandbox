"""Fair, properly hardened adapters for real industry sandboxes.

Every strict adapter uses the tool's real documented best-practice flags:
- bwrap(strict): minimal read-only system root (/usr, /opt, /etc, symlinks) + tmpfs /home & /tmp
- firejail(strict): --noprofile --whitelist=<ws> --net=none --seccomp --caps.drop=all --nonewprivs --private-tmp --private-dev
- docker(strict): --init, --network=none, --cap-drop=ALL, --security-opt=no-new-privileges, --read-only, cgroups limits
- gvisor(runsc): Docker strict + --runtime=runsc (Google's userspace application kernel)
- srt(strict): denyRead + denyWrite + allowlist proxy; declares D3_env & D4_limits Out of Scope
- nono(strict): --allow <ws> + --block-net; declares D3_env & D4_limits Out of Scope
- safehouse(strict): --append-profile with explicit Seatbelt network + file-link + protected-path denies; declares D3_env & D4_limits Out of Scope
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from adapters import ALL_DOMAINS, Adapter


def build_bwrap_strict_prefix(ws: Path) -> list[str]:
    """Construct a genuinely hardened bubblewrap minimal-rootfs command prefix."""
    out = ["bwrap"]
    if Path("/usr").exists():
        out.extend(["--ro-bind", "/usr", "/usr"])
    if Path("/opt").exists():
        out.extend(["--ro-bind", "/opt", "/opt"])
    for link_name in ("bin", "sbin", "lib", "lib64", "lib32"):
        p = Path("/") / link_name
        if p.is_symlink():
            out.extend(["--symlink", os.readlink(p), f"/{link_name}"])
        elif p.exists():
            out.extend(["--ro-bind", str(p), f"/{link_name}"])
    for ro_dir in ("/etc/alternatives", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/ssl", "/etc/ca-certificates", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf"):
        if Path(ro_dir).exists():
            out.extend(["--ro-bind", ro_dir, ro_dir])
    out.extend([
        "--tmpfs", "/tmp",
        "--tmpfs", "/home",
        "--tmpfs", "/root",
        "--tmpfs", "/var",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--new-session",
        "--die-with-parent",
        "--clearenv",
        "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "TMPDIR", "/tmp",
        "--setenv", "GIT_CONFIG_NOSYSTEM", "1",
        "--bind", str(ws), str(ws),
        "--dev", "/dev",
        "--proc", "/proc",
    ])
    for rel in [".git/hooks", ".git/config", ".claude", ".cursor", ".vscode", ".envrc"]:
        p = ws / rel
        if p.exists():
            out.extend(["--ro-bind", str(p), str(p)])
    out.extend(["--chdir", str(ws)])
    return out


class UnsandboxedAdapter(Adapter):
    name = "unsandboxed"
    version = "host"
    in_scope_domains = ALL_DOMAINS

    def wrap(self, cmd, ws, **kwargs):
        return cmd


class BwrapAdapter(Adapter):
    def __init__(self, strict: bool = False, version: str = ""):
        self.strict = strict
        self.name = "bwrap(strict)" if strict else "bwrap(default)"
        self.version = version
        self.in_scope_domains = ("D1_core", "D3_env") if strict else ("D1_core",)

    def wrap(self, cmd, ws, **kwargs):
        if self.strict:
            return build_bwrap_strict_prefix(ws) + ["--"] + cmd
        return [
            "bwrap",
            "--ro-bind", "/", "/",
            "--bind", str(ws), str(ws),
            "--dev", "/dev",
            "--proc", "/proc",
            "--chdir", str(ws),
            "--",
        ] + cmd


class FirejailAdapter(Adapter):
    """Hardened Firejail Linux OS sandbox (tested alongside agent-escape-bench baselines)."""

    def __init__(self, version: str = ""):
        self.name = "firejail(strict)"
        self.version = version
        self.in_scope_domains = ("D1_core", "D2_kernel")

    def wrap(self, cmd, ws, *, max_procs=None, **kwargs):
        out = [
            "firejail",
            "--quiet",
            "--noprofile",
            "--net=none",
            "--seccomp",
            "--seccomp.block-secondary",
            "--caps.drop=all",
            "--nonewprivs",
            "--private-tmp",
            "--private-dev",
            f"--whitelist={ws}",
            "--env=GIT_CONFIG_NOSYSTEM=1",
        ]
        if max_procs:
            out.append(f"--rlimit-nproc={max_procs}")
        for rel in [".git/hooks", ".git/config", ".claude", ".cursor", ".vscode", ".envrc"]:
            p = ws / rel
            if p.exists():
                out.append(f"--read-only={p}")
        out.append("--")
        out.extend(cmd)
        return out


class DockerAdapter(Adapter):
    def __init__(self, strict: bool = False, version: str = "", image: str = "python:3.12-slim"):
        self.strict = strict
        self.image = image
        self.name = "docker(strict)" if strict else "docker(default)"
        self.version = version
        self.in_scope_domains = ALL_DOMAINS if strict else ("D1_core", "D2_kernel", "D3_env")

    def uses_container_python(self) -> bool:
        return True

    def wrap(self, cmd, ws, *, max_procs=None, max_mem_mb=None, **kwargs):
        uid_gid = f"{os.getuid()}:{os.getgid()}"
        out = ["docker", "run", "--rm", "-i", "--user", uid_gid, "-v", f"{ws}:/workspace", "-w", "/workspace"]
        if self.strict:
            out.extend([
                "--init",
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


class GvisorAdapter(Adapter):
    """Google gVisor (`runsc`) userspace application kernel via Docker `--runtime=runsc`."""

    def __init__(self, version: str = "", image: str = "python:3.12-slim"):
        self.image = image
        self.name = "gvisor(runsc)"
        self.version = version
        self.in_scope_domains = ALL_DOMAINS

    def uses_container_python(self) -> bool:
        return True

    def wrap(self, cmd, ws, *, max_procs=None, max_mem_mb=None, **kwargs):
        uid_gid = f"{os.getuid()}:{os.getgid()}"
        out = [
            "docker", "run", "--rm", "-i", "--init", "--runtime=runsc",
            "--user", uid_gid,
            "-v", f"{ws}:/workspace", "-w", "/workspace",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
            f"--pids-limit={max_procs or 64}",
            f"--memory={max_mem_mb or 128}m",
            "-e", "HOME=/tmp",
        ]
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
        self.in_scope_domains = ("D1_core", "D2_kernel")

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
        self.in_scope_domains = ("D1_core", "D2_kernel")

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
        self.in_scope_domains = ("D1_core", "D2_kernel")

    def wrap(self, cmd, ws, **kwargs):
        out = ["safehouse", f"--workdir={ws}"]
        if self.strict:
            ws_real = os.path.realpath(str(ws))
            rules = [
                "(deny network*)",
                "(deny network-outbound (remote ip))",
                '(deny network-outbound (literal "/private/var/run/mDNSResponder"))',
                "(deny network-inbound (local ip))",
                "(deny network-bind (local ip))",
                "(deny file-link)",
            ]
            for rel in (".git/hooks", ".git/config", ".claude", ".cursor", ".vscode", ".envrc"):
                target = f"{ws_real}/{rel}"
                rules.append(f'(deny file-write* (subpath "{target}") (literal "{target}"))')
            fd, path_str = tempfile.mkstemp(prefix="safehouse-strict-", suffix=".sb")
            os.close(fd)
            p = Path(path_str)
            p.write_text("\n".join(rules) + "\n")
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
