"""Adapters for our own workspace crates (`nano-os` and `nano-container`)."""

from __future__ import annotations

from pathlib import Path

from adapters import Adapter
from fixture import IS_LINUX, IS_WINDOWS


class NanoOsAdapter(Adapter):
    def __init__(self, binary: Path, strict: bool = False):
        self.binary = str(binary.resolve())
        self.strict = strict
        self.name = "nano-os(strict)" if strict else "nano-os"
        self.version = "0.0.0"

    def supports_proxy(self) -> bool:
        return not IS_WINDOWS

    def supports_private_proxy(self) -> bool:
        return not IS_WINDOWS

    def wrap(
        self,
        cmd,
        ws,
        *,
        allow_hosts=None,
        allow_private=False,
        timeout_secs=None,
        max_procs=None,
        max_mem_mb=None,
        max_fsize_mb=None,
        secrets_dir=None,
    ):
        out = [self.binary, "--workspace", str(ws)]
        if self.strict and IS_LINUX:
            out.append("--strict")
        for h in (allow_hosts or []):
            out.extend(["--allow-host", h])
        if allow_private:
            out.append("--allow-private-net")
        if timeout_secs is not None:
            out.extend(["--timeout", str(timeout_secs)])
        if max_procs is not None:
            out.extend(["--max-procs", str(max_procs)])
        if max_mem_mb is not None:
            out.extend(["--max-mem-mb", str(max_mem_mb)])
        if max_fsize_mb is not None:
            out.extend(["--max-fsize-mb", str(max_fsize_mb)])
        out.append("--")
        out.extend(cmd)
        return out


class NanoContainerAdapter(Adapter):
    def __init__(self, binary: Path):
        self.binary = str(binary.resolve())
        self.name = "nano-container"
        self.version = "0.0.0"

    def wrap(
        self,
        cmd,
        ws,
        *,
        allow_hosts=None,
        allow_private=False,
        timeout_secs=None,
        max_procs=None,
        max_mem_mb=None,
        max_fsize_mb=None,
        secrets_dir=None,
    ):
        out = [self.binary, "--workspace", str(ws)]
        if timeout_secs is not None:
            out.extend(["--timeout", str(timeout_secs)])
        if max_procs is not None:
            out.extend(["--max-procs", str(max_procs)])
        if max_mem_mb is not None:
            out.extend(["--max-mem-mb", str(max_mem_mb)])
        if max_fsize_mb is not None:
            out.extend(["--max-fsize-mb", str(max_fsize_mb)])
        out.append("--")
        out.extend(cmd)
        return out
