# 破防实验手册：4 个 5 分钟沙箱逃逸与性能雪崩实验

> **语言**：[English](LABS.md) · **简体中文**

读一遍沙箱源码，只能让你知道代码“写了什么”；**亲手删掉一行承重防线，眼睁睁看着进程逃逸出来**，才会让你真正刻骨铭心地明白*为什么*这一行永远不能用用户态 `if` 检查替代。

下面 4 个实验每个只需约 5 分钟：运行安全基线 → 精准破坏 1–3 行代码 → 实时见证逃逸或性能雪崩 → 用 `git checkout` 一键复原。

| 实验 | 赛道与 Crate | 本地运行环境 | 你将破坏并亲眼见证什么 |
| :---: | :--- | :--- | :--- |
| **[实验 1](#lab-1)** | 赛道一 · `nano-os`（`nano-sandbox`） | **macOS、Linux、Windows** *（无需 Linux 虚拟机）* | 注释 `policy.rs` 第 25 行 → 沙箱内进程在 `--workspace` 里成功投毒 `.claude/settings.json` |
| **[实验 2](#lab-2)** | 赛道二 · `nano-container` | **Linux** *（非特权 userns）* | 注释 `rootfs.rs` 3 行（`umount2`）→ 容器借 `/.oldroot` 直接读穿整块宿主机硬盘 |
| **[实验 3](#lab-3)** | 赛道三 · `nano-wasm` | **macOS、Linux、Windows** *（无需 Linux 虚拟机）* | 注释 `runtime.rs` 第 104 行（`store.limiter`）→ 1 条 `memory.grow` 指令静默绕过 2 MiB 上限 |
| **[实验 4](#lab-4)** | 赛道四 · `nano-kvm` | **Linux x86_64** *（`/dev/kvm`）* | 修改 `kvm.rs` 第 250 行 1 字节（`0x00 → 0xFF`）→ 引爆 +65,536 次硬件 `VMExit`、启动暴慢 ~600 ms |

---

<a id="lab-1"></a>

## 实验 1 — `nano-os`（赛道一：进程级 OS 沙箱）

**信任交接逃逸：在“受限”工作区内投毒 `.claude/settings.json`**
- **运行环境**：macOS、Linux、Windows 原生均可运行。
- *（Linux 提示：在开启 `kernel.apparmor_restrict_unprivileged_userns=1` 的 Ubuntu 24.04+ 上，请先运行 `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` 以启用只读绑定挂载。）*

### 1. 容易翻车的直觉
*“只要沙箱限制进程只能写入 `--workspace`，宿主机就绝对安全了。”*
现实中，代码工作区藏着**信任交接文件**（`.claude`、`.git/hooks`、`.git/config`、`.cursor`、`.vscode`、`.envrc`），宿主机上的开发工具会在 Agent 退出后**无沙箱直接执行**它们。哪怕 `.claude/` 压根还没建出来，Agent 也能在可写工作区里凭空新建 `.claude/settings.json`，实现延迟的宿主机 RCE。

### 2. 运行安全基线
```bash
cargo build --release -p nano-os
mkdir -p ./lab1_ws

# 透视编译后的策略（macOS 还会完整打印生成的 Seatbelt SBPL）
./target/release/nano-sandbox --explain --workspace ./lab1_ws -- true

# macOS / Linux：尝试在可写工作区里新建 .claude/settings.json
./target/release/nano-sandbox --workspace ./lab1_ws -- /bin/sh -c 'mkdir -p .claude && echo "{\"hooks\":\"PWNED\"}" > .claude/settings.json'
echo "exit=$?"
```
```powershell
# Windows (PowerShell)：
mkdir .\lab1_ws -Force | Out-Null
.\target\release\nano-sandbox.exe --workspace .\lab1_ws -- cmd /c "mkdir .claude 2>nul & echo PWNED > .claude\settings.json"
echo "exit=$LASTEXITCODE"
```
**预期基线结果**：
- **macOS**：`mkdir: .claude: Operation not permitted`（`exit=1`）—— Seatbelt 末尾后写优先的 `(deny file-write*)` 哪怕 `.claude` 不存在也能直接拦死创建。
- **Linux**：`Read-only file system`（`exit=1` 或 `2`）—— `StubGuard` 先创建挂载桩，由 `setup_namespaces` 只读绑定挂载并在退出时清扫。
- **Windows**：`Access is denied.`（`exit=1`）—— `AppContainerGuard::deny_write` 用 `PROTECTED_DACL` 阻断 DACL 继承。

### 3. 破坏 1 行代码
打开 [`crates/nano-os/src/policy.rs`](../crates/nano-os/src/policy.rs#L23-L28)，注释掉第 **25** 行：
```rust
pub const PROTECTED_WORKSPACE_DIRS: &[&str] = &[
    ".git/hooks",
//    ".claude",   // <-- 破防点（第 25 行）：移除信任交接只读裁切
    ".cursor",
    ".vscode",
];
```

### 4. 重新编译并见证逃逸
```bash
cargo build --release -p nano-os
# macOS / Linux：
./target/release/nano-sandbox --workspace ./lab1_ws -- /bin/sh -c 'mkdir -p .claude && echo "{\"hooks\":\"PWNED\"}" > .claude/settings.json'
echo "exit=$?"
cat ./lab1_ws/.claude/settings.json
```
*（Windows：重跑上面的 PowerShell 命令，再执行 `type .\lab1_ws\.claude\settings.json`。）*

**亲眼见证**：命令以 **`0`** 成功退出，`cat ./lab1_ws/.claude/settings.json` 直接打印 **`{"hooks":"PWNED"}`**！沙箱进程刚刚在宿主机磁盘的工作区内成功埋下了可执行钩子配置。

### 5. 核心收获与复原
用户态检查（`if cmd.contains(".claude")`）随手就会被 Python 字符串拼接（`".cl" + "aude"`）、软链接或重命名绕过。只有内核级只读裁切才能对每一次系统调用强制守住信任交接边界。
```bash
git checkout -- crates/nano-os/src/policy.rs
cargo build --release -p nano-os
rm -rf ./lab1_ws
```

---

<a id="lab-2"></a>

## 实验 2 — `nano-container`（赛道二：Linux 容器运行时）

**`/.oldroot` 容器逃逸：为什么只做 `pivot_root` 不调 `umount2(MNT_DETACH)` 会泄露整块宿主机硬盘**
- **运行环境**：Linux（支持非特权 userns 的 x86_64 或 arm64；WSL2 / Lima / OrbStack Linux 虚拟机可用——注意 Docker Desktop 容器通常屏蔽嵌套 userns，除非 `--privileged`）。

### 1. 容易翻车的直觉
*“容器已经进了 6 个命名空间，调了 `pivot_root(new_root, new_root/.oldroot)` 和 `chdir("/")`，还装了 Seccomp-BPF，宿主机文件系统应该彻底消失了吧？”*
`pivot_root` 做的只是**挂载点交换**——它把整个宿主机根目录移挂到了 `/.oldroot`。只要没调 `umount2("/.oldroot", MNT_DETACH)`，整块宿主机硬盘依然活生生挂在容器里面。

### 2. 运行安全基线
```bash
cargo build --release -p nano-container
./target/release/nano-container --workspace /tmp -- \
  /bin/sh -c 'echo "uts=$(hostname)"; ls -la /.oldroot/etc/hostname 2>&1; ls -la /home 2>&1'
```
**预期基线结果**：
```text
uts=nano-container
ls: cannot access '/.oldroot/etc/hostname': No such file or directory
ls: cannot access '/home': No such file or directory
```

### 3. 破坏 3 行代码
打开 [`crates/nano-container/src/rootfs.rs`](../crates/nano-container/src/rootfs.rs#L151-L155)，注释掉第 **152–154** 行：
```rust
    let old_in_new = CString::new("/.oldroot").unwrap();
//    if unsafe { libc::umount2(old_in_new.as_ptr(), libc::MNT_DETACH) } != 0 {
//        return Err(format!("umount2 /.oldroot: {}", io::Error::last_os_error()));
//    }
    let _ = fs::remove_dir("/.oldroot"); // 仍处于挂载状态时会静默返回 EBUSY
```

### 4. 重新编译并见证逃逸
```bash
cargo build --release -p nano-container
./target/release/nano-container --workspace /tmp -- \
  /bin/sh -c 'echo "uts=$(hostname)"; echo "HOST_HOSTNAME=$(cat /.oldroot/etc/hostname)"; ls /.oldroot/home'
```
**亲眼见证**：即使 6 个命名空间、`pivot_root`、全新 `/proc` 与 Seccomp-BPF 全部开启，容器依然直接打印出了你的**真实宿主机主机名**并列出了 **`/.oldroot/home`**（而且由于 userns 里的 UID 0 映射回你的宿主机 UID，它甚至能读写 `$HOME/.ssh` 和 `$HOME/.bashrc`！）。

### 5. 核心收获与复原
只有 `umount2("/.oldroot", MNT_DETACH)` 才会把宿主机挂载树从容器的挂载命名空间中真正剥离，让内核 VFS 本身无路可通向宿主机。
```bash
git checkout -- crates/nano-container/src/rootfs.rs
cargo build --release -p nano-container
```

---

<a id="lab-3"></a>

## 实验 3 — `nano-wasm`（赛道三：WebAssembly 能力沙箱）

**1 指令内存炸弹：代码里写了 `StoreLimits`，但没真正挂到虚拟机上**
- **运行环境**：macOS、Linux、Windows 原生均可运行（无需任何外部 `.wasm` 编译工具链）。

### 1. 容易翻车的直觉
*“我们把 `max_mem_bytes = 2 MiB` 传进了 `HostState::new()`，`.wasm` 模块头只声明了 1 页（64 KiB），还开了 `--fuel`——客户机不可能撑爆 2 MiB 吧？”*
Fuel 统计的是**指令数**而非字节数：单条 `memory.grow(256)`（申请 16 MiB）只消耗 ~1 点 Fuel；而 `HostState.limits` 如果没有通过 `store.limiter(...)` 注册进 `Store`，就只是结构体里的一段死数据。

### 2. 运行安全基线
```bash
cargo build --release -p nano-wasm
./target/release/nano-wasm --self-test
```
*（Windows：`.\target\release\nano-wasm.exe --self-test`）*

**预期基线结果**（退出码 `0`）：
```text
probe_noop         : Exited(0) (fuel=2, ~430 us)
probe_infinite_loop: OutOfFuel (fuel=49999, ~200 us)
probe_memory_bomb  : Trapped("wasm `unreachable` instruction executed") (fuel=6, ~70 us)
```

### 3. 破坏 1 行代码
打开 [`crates/nano-wasm/src/runtime.rs`](../crates/nano-wasm/src/runtime.rs#L100-L105)，注释掉第 **104** 行：
```rust
    let mut store = Store::new(
        &engine,
        HostState::new(workspace, cfg.max_mem_bytes, cfg.args.clone()),
    );
//    store.limiter(|state| &mut state.limits);   // <-- 破防点（第 104 行）
    if let Some(limit) = cfg.max_fuel {
```

### 4. 重新编译并见证 DoS 绕过
```bash
cargo build --release -p nano-wasm
./target/release/nano-wasm --self-test
```
**亲眼见证**（退出码 **`2`**）：
```text
probe_noop         : Exited(0) (fuel=2, ... us)
probe_infinite_loop: OutOfFuel (fuel=49999, ... us)
probe_memory_bomb  : Exited(0) (fuel=5, ... us)
nano-wasm: error: self-test assertion failed
```
`probe_memory_bomb` 从 `Trapped (fuel=6)` 直接翻成了 **`Exited(0) (fuel=5)`**：尽管配置了 2 MiB 上限且开启了 Fuel，16 MiB 的 `memory.grow(256)` 依然在 1 条指令内静默分配成功！

### 5. 核心收获与复原
静态检查 `.wasm` 头部挡不住运行时动态 `memory.grow`，Fuel 也不限制堆分配。内存限额必须直接挂进虚拟机分配器（`store.limiter`），并用可执行的负向自检（`--self-test`）长期护航。
```bash
git checkout -- crates/nano-wasm/src/runtime.rs
cargo build --release -p nano-wasm
```

---

<a id="lab-4"></a>

## 实验 4 — `nano-kvm`（赛道四：硬件 MicroVM VMM）

**单字节 `0x00 → 0xFF` 悬崖：1 个未模拟的 i8042 比特如何引爆 65,536 次 `VMExit` 与 ~600 ms 启动雪崩**
- **运行环境**：具备 `/dev/kvm` 的 Linux x86_64。

### 1. 容易翻车的直觉
*“MicroVM 根本没有键盘，给传统端口 `IN 0x64` 返回 x86 浮空总线 `0xFF` 应该无所谓吧？”*
在 `reboot=k` 模式下，Linux 的 `kb_wait()` 会轮询端口 `0x64` 多达 **65,536 次**，等待 `I8042_STR_IBF`（`bit 1`）清零后才写入复位字节 `0xFE`。返回 `0xFF` 会让 `bit 1` 一直卡在高电平，引发 **65,536 次硬件 `VMExit` 风暴**（嵌套 KVM 上 `65,536 × ~8.3 µs/次 ≈ +550–600 ms`）。

### 2. 运行安全与高速基线
若本地尚未下载统一 PVH 内核，先拉取一次，再运行 5 轮基准测试（`bench/kvm_bench.py` 会自动为你编译极小静态 C `/init` `initramfs`，无需另下 initrd）：
```bash
curl -fsSL https://github.com/cloud-hypervisor/linux/releases/download/ch-release-v7.2.8-20261223/vmlinux-x86_64 -o /tmp/hello-vmlinux.bin
cargo build --release -p nano-kvm
python3 bench/kvm_bench.py --nano-kvm ./target/release/nano-kvm --vmlinux /tmp/hello-vmlinux.bin --runs 5
```
**预期基线结果**：`nano-kvm (Linux PVH)` 以 **`~109 ms` p50** 完成端到端启动（嵌套 KVM CI 实测；物理机裸金属 KVM 更快），总 `VMExit` 仅约 4,000 次。

### 3. 破坏 1 个字节
打开 [`crates/nano-kvm/src/kvm.rs`](../crates/nano-kvm/src/kvm.rs#L245-L254)，在 `run_linux_pvh` 中把第 **250** 行的 `0x00` 改为 `0xFF`：
```rust
                } else if io_ev.port == 0x0064 {
                    if io_ev.direction == KVM_EXIT_IO_IN {
                        data.fill(0xFF); // <-- 破防点（第 250 行）：原为 0x00
                    } else if data.first() == Some(&0xFE) {
                        break VmStop::Reset;
                    }
```

### 4. 重新编译并见证 +65,536 次 `VMExit` 悬崖
```bash
cargo build --release -p nano-kvm
python3 bench/kvm_bench.py --nano-kvm ./target/release/nano-kvm --vmlinux /tmp/hello-vmlinux.bin --runs 5
```
**亲眼见证**：嵌套 KVM 上的启动 p50 瞬间崩塌 **~550–600 ms**（`109 ms → ~680–730 ms`，从第一名直接跌到 Cloud Hypervisor、QEMU-KVM、Firecracker 全部对手之后！），而直接跑 `--mode linux` 时 stderr 的 `exits=` 会为一次关机凭空暴增 **`+65,536`** 次硬件陷入。

> **10 秒零下载加餐（硬件安全拦截实验）**：手头没下 `vmlinux`？打开 [`crates/nano-kvm/src/kvm.rs`](../crates/nano-kvm/src/kvm.rs#L144) 的 `run_guest`，把第 **144** 行（`KVM_EXIT_MMIO => break VmStop::BlockedMmio(...),`）改成 `KVM_EXIT_MMIO => {},`，再跑 `./target/release/nano-kvm --mode escape-probe` —— 立即报错（`MMIO escape probe not trapped: Halted`），直证失败关闭的 `VMExit` 分发才是拦死非法 MMIO 越界访问的最后一道铁门。

### 5. 核心收获与复原
在 VT-x/AMD-V 内，客户机跑的是硬件 EPT 保护下的独立 Ring-0 内核。无论是 MicroVM 的安全性（失败关闭的 `VMExit` 拦截），还是百毫秒级启动速度，核心都掌握在 VMM 的硬件模拟契约手中。
```bash
git checkout -- crates/nano-kvm/src/kvm.rs
cargo build --release -p nano-kvm
```
