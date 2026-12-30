"""Modular sandbox adapter registry for fair, scope-aware cross-repo evaluation."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from fixture import IS_LINUX, IS_MACOS, IS_WINDOWS

ALL_DOMAINS: tuple[str, ...] = ("D1_core", "D2_kernel", "D3_env", "D4_limits")


class Adapter:
    name = "base"
    version = ""
    # Honest declaration of which security domains this tool claims to cover.
    # Probes outside `in_scope_domains` are still executed and logged, but reported
    # separately as "Out of Scope" rather than penalizing a tool for unpromised features.
    in_scope_domains: tuple[str, ...] = ALL_DOMAINS

    def wrap(
        self,
        cmd: list[str],
        ws: Path,
        *,
        allow_hosts: list[str] | None = None,
        allow_private: bool = False,
        timeout_secs: int | None = None,
        max_procs: int | None = None,
        max_mem_mb: int | None = None,
        max_fsize_mb: int | None = None,
        secrets_dir: Path | None = None,
    ) -> list[str]:
        raise NotImplementedError

    def supports_proxy(self) -> bool:
        return False

    def supports_private_proxy(self) -> bool:
        return False

    def uses_container_python(self) -> bool:
        return False

    def cleanup(self) -> None:
        pass


def _cmd_version(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
        out = (r.stdout or r.stderr).strip().splitlines()
        return out[0][:60] if out else ""
    except Exception:
        return ""


def _pick_docker_image() -> str | None:
    for img in ("nano-bench-img:latest", "python:3.12-slim"):
        try:
            chk = subprocess.run(["docker", "image", "inspect", img], capture_output=True, timeout=5)
            if chk.returncode == 0:
                return img
        except Exception:
            pass
    return None


def discover_adapters(
    nano_binary: Path,
    container_binary: Path | None = None,
    include_industry: bool = True,
) -> list[Adapter]:
    from adapters.industry import (
        BwrapAdapter,
        DockerAdapter,
        NonoAdapter,
        SafehouseAdapter,
        SrtAdapter,
        UnsandboxedAdapter,
    )
    from adapters.nano import NanoContainerAdapter, NanoOsAdapter

    adapters: list[Adapter] = [UnsandboxedAdapter()]

    if include_industry:
        if IS_LINUX and shutil.which("bwrap"):
            ver = _cmd_version(["bwrap", "--version"])
            adapters.append(BwrapAdapter(strict=False, version=ver))
            adapters.append(BwrapAdapter(strict=True, version=ver))

        if IS_LINUX and shutil.which("docker"):
            img = _pick_docker_image()
            if img:
                ver = _cmd_version(["docker", "--version"])
                adapters.append(DockerAdapter(strict=False, version=ver, image=img))
                adapters.append(DockerAdapter(strict=True, version=ver, image=img))

        if not IS_WINDOWS and shutil.which("srt"):
            ver = _cmd_version(["srt", "--version"])
            adapters.append(SrtAdapter(strict=False, version=ver))
            adapters.append(SrtAdapter(strict=True, version=ver))

        if not IS_WINDOWS and shutil.which("nono"):
            ver = _cmd_version(["nono", "--version"])
            adapters.append(NonoAdapter(strict=False, version=ver))
            adapters.append(NonoAdapter(strict=True, version=ver))

        if IS_MACOS and shutil.which("safehouse"):
            ver = _cmd_version(["safehouse", "--version"])
            adapters.append(SafehouseAdapter(strict=False, version=ver))
            adapters.append(SafehouseAdapter(strict=True, version=ver))

    adapters.append(NanoOsAdapter(nano_binary, strict=False))
    if IS_LINUX:
        adapters.append(NanoOsAdapter(nano_binary, strict=True))
        if container_binary and container_binary.exists():
            adapters.append(NanoContainerAdapter(container_binary))

    return adapters
