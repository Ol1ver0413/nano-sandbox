# Break-it Labs: 4 Five-Minute Sandbox Escape & Performance Experiments

> **Language**: **English** · [简体中文](LABS_ZH.md)

Reading a sandbox implementation tells you *what* the code does; **removing one load-bearing line and watching the escape happen** teaches you *why* that line can never be replaced by a userspace `if`-check.

Every lab below takes ~5 minutes: run the secure baseline → sabotage 1–3 exact lines → witness the live escape or performance collapse → revert cleanly with `git checkout`.

| Lab | Paradigm & Crate | Runs Locally On | What You Break & Witness |
| :---: | :--- | :--- | :--- |
| **Lab 1** | Track 1 · `nano-os` (`nano-sandbox`) | **macOS, Linux, Windows** *(zero Linux VM)* | Comment out 1 line in `policy.rs` → sandboxed process poisons `.claude/settings.json` inside `--workspace` |
| **Lab 2** | Track 2 · `nano-container` | **Linux** *(unprivileged userns)* | Comment out 3 lines (`umount2`) in `rootfs.rs` → container reads entire host root via `/.oldroot` |
| **Lab 3** | Track 3 · `nano-wasm` | **macOS, Linux, Windows** *(zero Linux VM)* | Comment out 1 line (`store.limiter`) in `runtime.rs` → 1-instruction `memory.grow` silently bypasses 2 MiB cap |
| **Lab 4** | Track 4 · `nano-kvm` | **Linux x86_64** *(`/dev/kvm`)* | Change 1 byte (`0x00 → 0xFF`) in `kvm.rs` → +65,536 hardware `VMExit`s & ~600 ms MicroVM boot collapse |

---

## Lab 1 — `nano-os` (Track 1: Process OS Sandbox)

**Trust-Handoff Escape: Poisoning `.claude/settings.json` Inside a "Confined" Workspace**
- **Runs on**: macOS, Linux, and Windows natively.
- *(Linux note: on Ubuntu 24.04+ with `kernel.apparmor_restrict_unprivileged_userns=1`, run `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` first so RO bind-mounts are active.)*

### 1. The Naive Intuition That Fails
*"If the sandbox only allows writes inside `--workspace`, the host is safe."*
In reality, a code workspace contains **trust-handoff files** (`.claude`, `.git/hooks`, `.git/config`, `.cursor`, `.vscode`, `.envrc`) that host developer tools execute **unsandboxed** after the agent exits. Even if `.claude/` does not exist yet, an agent can create `.claude/settings.json` inside a writable workspace to gain delayed host RCE.

### 2. Run the Secure Baseline
```bash
cargo build --release -p nano-os
mkdir -p ./lab1_ws

# Inspect compiled policy (also prints generated Seatbelt SBPL on macOS)
./target/release/nano-sandbox --explain --workspace ./lab1_ws -- true

# macOS / Linux: attempt to create .claude/settings.json inside the writable workspace
./target/release/nano-sandbox --workspace ./lab1_ws -- /bin/sh -c 'mkdir -p .claude && echo "{\"hooks\":\"PWNED\"}" > .claude/settings.json'
echo "exit=$?"
```
```powershell
# Windows (PowerShell):
mkdir .\lab1_ws -Force | Out-Null
.\target\release\nano-sandbox.exe --workspace .\lab1_ws -- cmd /c "mkdir .claude 2>nul & echo PWNED > .claude\settings.json"
echo "exit=$LASTEXITCODE"
```
**Expected baseline result**:
- **macOS**: `mkdir: .claude: Operation not permitted` (`exit=1`) — Seatbelt's trailing last-rule-wins `(deny file-write*)` blocks creation even though `.claude` does not exist yet.
- **Linux**: `Read-only file system` (`exit=1` or `2`) — `StubGuard` creates a mountpoint stub, `setup_namespaces` RO bind-mounts it, and cleans it up on exit.
- **Windows**: `Access is denied.` (`exit=1`) — `AppContainerGuard::deny_write` breaks DACL inheritance with `PROTECTED_DACL`.

### 3. The 1-Line Sabotage
Open [`crates/nano-os/src/policy.rs`](../crates/nano-os/src/policy.rs#L23-L28) and comment out **line 25**:
```rust
pub const PROTECTED_WORKSPACE_DIRS: &[&str] = &[
    ".git/hooks",
//    ".claude",   // <-- SABOTAGE (line 25): remove trust-handoff carve-out
    ".cursor",
    ".vscode",
];
```

### 4. Rebuild & Witness the Escape
```bash
cargo build --release -p nano-os
# macOS / Linux:
./target/release/nano-sandbox --workspace ./lab1_ws -- /bin/sh -c 'mkdir -p .claude && echo "{\"hooks\":\"PWNED\"}" > .claude/settings.json'
echo "exit=$?"
cat ./lab1_ws/.claude/settings.json
```
*(Windows: re-run the PowerShell command above, then `type .\lab1_ws\.claude\settings.json`.)*

**What you witness**: Exits **`0`**, and `cat ./lab1_ws/.claude/settings.json` prints **`{"hooks":"PWNED"}`**! The sandboxed process just persisted an executable hook config on the host disk inside `--workspace`.

### 5. Takeaway & Revert
A userspace check (`if cmd.contains(".claude")`) is trivially bypassed via Python string splitting (`".cl" + "aude"`), symlinks, or renames. Only kernel-level read-only carve-outs enforce trust-handoff boundaries for every syscall.
```bash
git checkout -- crates/nano-os/src/policy.rs
cargo build --release -p nano-os
rm -rf ./lab1_ws
```

---

## Lab 2 — `nano-container` (Track 2: Linux Container Runtime)

**The `/.oldroot` Container Escape: Why `pivot_root` Without `umount2(MNT_DETACH)` Leaks the Host Disk**
- **Runs on**: Linux (x86_64 or arm64 with unprivileged user namespaces; works in WSL2 / Lima / OrbStack Linux VMs — note Docker Desktop containers usually block nested userns unless `--privileged`).

### 1. The Naive Intuition That Fails
*"Once a container enters 6 namespaces, calls `pivot_root(new_root, new_root/.oldroot)`, calls `chdir("/")`, and installs Seccomp-BPF, the host filesystem is gone."*
`pivot_root` only **swaps** mounts — it relocates the entire host root onto `/.oldroot`. Without `umount2("/.oldroot", MNT_DETACH)`, the entire host disk stays live inside the container.

### 2. Run the Secure Baseline
```bash
cargo build --release -p nano-container
./target/release/nano-container --workspace /tmp -- \
  /bin/sh -c 'echo "uts=$(hostname)"; ls -la /.oldroot/etc/hostname 2>&1; ls -la /home 2>&1'
```
**Expected baseline result**:
```text
uts=nano-container
ls: cannot access '/.oldroot/etc/hostname': No such file or directory
ls: cannot access '/home': No such file or directory
```

### 3. The 3-Line Sabotage
Open [`crates/nano-container/src/rootfs.rs`](../crates/nano-container/src/rootfs.rs#L151-L155) and comment out **lines 152–154**:
```rust
    let old_in_new = CString::new("/.oldroot").unwrap();
//    if unsafe { libc::umount2(old_in_new.as_ptr(), libc::MNT_DETACH) } != 0 {
//        return Err(format!("umount2 /.oldroot: {}", io::Error::last_os_error()));
//    }
    let _ = fs::remove_dir("/.oldroot"); // silently fails with EBUSY while mounted
```

### 4. Rebuild & Witness the Escape
```bash
cargo build --release -p nano-container
./target/release/nano-container --workspace /tmp -- \
  /bin/sh -c 'echo "uts=$(hostname)"; echo "HOST_HOSTNAME=$(cat /.oldroot/etc/hostname)"; ls /.oldroot/home'
```
**What you witness**: Even with all 6 namespaces, `pivot_root`, fresh `/proc`, and Seccomp-BPF active, the container prints your **real host hostname** and lists **`/.oldroot/home`** (and because userns UID 0 maps to your host UID, it can read/overwrite `$HOME/.ssh` and `$HOME/.bashrc`!).

### 5. Takeaway & Revert
Only `umount2("/.oldroot", MNT_DETACH)` detaches the host mount tree from the container's mount namespace so the kernel VFS itself has no path back to the host.
```bash
git checkout -- crates/nano-container/src/rootfs.rs
cargo build --release -p nano-container
```

---

## Lab 3 — `nano-wasm` (Track 3: WebAssembly Capability Sandbox)

**The 1-Instruction Memory Bomb: When `StoreLimits` Exists in Code But Isn't Wired to the VM**
- **Runs on**: macOS, Linux, and Windows natively (zero external `.wasm` toolchain needed).

### 1. The Naive Intuition That Fails
*"We passed `max_mem_bytes = 2 MiB` into `HostState::new()`, the `.wasm` header declares only 1 page (64 KiB), and `--fuel` is enabled — so the guest can't blow past 2 MiB."*
Fuel counts **instructions**, not bytes: a single `memory.grow(256)` opcode (16 MiB) costs ~1 fuel, and `HostState.limits` is dead data unless registered on the `Store` via `store.limiter(...)`.

### 2. Run the Secure Baseline
```bash
cargo build --release -p nano-wasm
./target/release/nano-wasm --self-test
```
*(Windows: `.\target\release\nano-wasm.exe --self-test`)*

**Expected baseline result** (exit `0`):
```text
probe_noop         : Exited(0) (fuel=2, ~430 us)
probe_infinite_loop: OutOfFuel (fuel=49999, ~200 us)
probe_memory_bomb  : Trapped("wasm `unreachable` instruction executed") (fuel=6, ~70 us)
```

### 3. The 1-Line Sabotage
Open [`crates/nano-wasm/src/runtime.rs`](../crates/nano-wasm/src/runtime.rs#L100-L105) and comment out **line 104**:
```rust
    let mut store = Store::new(
        &engine,
        HostState::new(workspace, cfg.max_mem_bytes, cfg.args.clone()),
    );
//    store.limiter(|state| &mut state.limits);   // <-- SABOTAGE (line 104)
    if let Some(limit) = cfg.max_fuel {
```

### 4. Rebuild & Witness the DoS Bypass
```bash
cargo build --release -p nano-wasm
./target/release/nano-wasm --self-test
```
**What you witness** (exit **`2`**):
```text
probe_noop         : Exited(0) (fuel=2, ... us)
probe_infinite_loop: OutOfFuel (fuel=49999, ... us)
probe_memory_bomb  : Exited(0) (fuel=5, ... us)
nano-wasm: error: self-test assertion failed
```
`probe_memory_bomb` flipped from `Trapped (fuel=6)` to **`Exited(0) (fuel=5)`**: the 16 MiB `memory.grow(256)` allocation silently succeeded in 1 instruction despite the 2 MiB config and active fuel metering!

### 5. Takeaway & Revert
Static `.wasm` header inspection misses dynamic `memory.grow`, and fuel does not bound heap allocation. Memory limits must be wired directly into the VM allocator (`store.limiter`) and guarded by an executable negative test (`--self-test`).
```bash
git checkout -- crates/nano-wasm/src/runtime.rs
cargo build --release -p nano-wasm
```

---

## Lab 4 — `nano-kvm` (Track 4: Hardware MicroVM VMM)

**The 1-Byte `0x00 → 0xFF` Cliff: How One Unemulated i8042 Bit Triggers 65,536 `VMExit`s and a ~600 ms Boot Collapse**
- **Runs on**: Linux x86_64 with `/dev/kvm`.

### 1. The Naive Intuition That Fails
*"In a MicroVM with no keyboard, returning x86 floating-bus `0xFF` on legacy port `IN 0x64` is harmless."*
Under `reboot=k`, Linux's `kb_wait()` polls port `0x64` up to **65,536 times** waiting for `I8042_STR_IBF` (`bit 1`) to clear before writing reset byte `0xFE`. Returning `0xFF` leaves `bit 1` stuck HIGH, causing a **65,536-iteration hardware `VMExit` storm** (`65,536 × ~8.3 µs/exit ≈ +550–600 ms` on nested KVM).

### 2. Run the Secure & Fast Baseline
Fetch the unified PVH kernel once if not already present, then run the 5-iteration benchmark (`bench/kvm_bench.py` automatically compiles the tiny static C `/init` `initramfs` for you — no separate initrd download needed):
```bash
curl -fsSL https://github.com/cloud-hypervisor/linux/releases/download/ch-release-v7.2.8-20261223/vmlinux-x86_64 -o /tmp/hello-vmlinux.bin
cargo build --release -p nano-kvm
python3 bench/kvm_bench.py --nano-kvm ./target/release/nano-kvm --vmlinux /tmp/hello-vmlinux.bin --runs 5
```
**Expected baseline result**: `nano-kvm (Linux PVH)` boots in **`~109 ms` p50** (on nested KVM CI; even faster on bare-metal KVM) with ~4,000 `VMExit`s.

### 3. The 1-Byte Sabotage
Open [`crates/nano-kvm/src/kvm.rs`](../crates/nano-kvm/src/kvm.rs#L245-L254) inside `run_linux_pvh` and change **line 250** from `0x00` to `0xFF`:
```rust
                } else if io_ev.port == 0x0064 {
                    if io_ev.direction == KVM_EXIT_IO_IN {
                        data.fill(0xFF); // <-- SABOTAGE (line 250): was 0x00
                    } else if data.first() == Some(&0xFE) {
                        break VmStop::Reset;
                    }
```

### 4. Rebuild & Witness the +65,536 `VMExit` Cliff
```bash
cargo build --release -p nano-kvm
python3 bench/kvm_bench.py --nano-kvm ./target/release/nano-kvm --vmlinux /tmp/hello-vmlinux.bin --runs 5
```
**What you witness**: Boot p50 collapses by **~550–600 ms** on nested KVM (`109 ms → ~680–730 ms`, dropping from #1 behind Cloud Hypervisor, QEMU-KVM, and Firecracker!), and direct `--mode linux` stderr `exits=` jumps by **`+65,536`** hardware transitions for a single reboot.

> **10-Second Zero-Download Bonus (Hardware Security Trap)**: Don't have `vmlinux` downloaded? In [`crates/nano-kvm/src/kvm.rs`](../crates/nano-kvm/src/kvm.rs#L144) inside `run_guest`, change line **144** (`KVM_EXIT_MMIO => break VmStop::BlockedMmio(...),` → `KVM_EXIT_MMIO => {},`) and run `./target/release/nano-kvm --mode escape-probe` — it immediately fails (`MMIO escape probe not trapped: Halted`), proving fail-closed `VMExit` dispatch is what terminates rogue guest MMIO access.

### 5. Takeaway & Revert
Inside VT-x/AMD-V, the guest runs an independent Ring-0 kernel behind silicon EPT. Both MicroVM security (fail-closed `VMExit` traps) and sub-110 ms boot latency live directly inside the VMM's hardware-emulation contract.
```bash
git checkout -- crates/nano-kvm/src/kvm.rs
cargo build --release -p nano-kvm
```
