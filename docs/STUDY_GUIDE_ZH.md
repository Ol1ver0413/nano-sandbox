# AI Agent 沙箱工程学习手册

> **语言**：[English](STUDY_GUIDE.md) · **简体中文**

这是一份同时写给三类读者的自底向上实战教材：
- **零基础小白**：先彻底搞懂*为什么*用户态 `if` 检查一定会失效，以及一个真沙箱由哪 6 块积木拼成。
- **Agent Infra 工程师**：逐行追踪这 6 块积木如何干净地装配到宿主机 OS 内核、Linux 容器、WebAssembly 虚拟机与 KVM 硬件 MicroVM 上。
- **Agent Sandbox 岗位面试候选人**：吃透一线沙箱团队高频追问的 12 道系统设计与安全真题——每道题都直接锚定到本仓源码与实测数据。

![Agent 沙箱模块化组装架构](assets/zh/arch-modules.svg)

![四类隔离范式纵切对比](assets/zh/arch-paradigms.svg)

---

## 第一部分 — 为什么 AI Agent 需要沙箱与 6 块核心积木

### 为什么 AI Agent 需要沙箱？
传统软件运行的是开发者提前写死、经过审核的代码；而 AI Agent 是在本机**现场生成并执行任意 Shell / Python 命令**。一旦仓库文档或网页里藏着 Prompt 注入，或模型幻觉写歪一条命令，裸跑的 Agent 就会继承你的全部宿主机权限（`~/.ssh`、云端 API 密钥、`.git/hooks` 与内外网）。沙箱的价值在于把爆炸半径死死锁在 `--workspace` 之内，哪怕 Agent 被完全攻破也伤不到宿主机。

![为什么 AI Agent 需要沙箱](assets/zh/why-sandbox.svg)

### 为什么用户态 `if` 检查永远防不住逃逸？
在业务代码里检查命令或路径（例如 `if path.contains(".ssh")`），本质上是在和不可信代码处在同一权限层里“猜它会不会干坏事”。恶意代码一秒就能绕过字符串过滤：
- **路径间接跳转**：软链接（`symlink`）、硬链接、`..` 相对路径穿越、以及检查与打开之间的 TOCTOU 重命名竞态。
- **动态解释器绕过**：`python3 -c 'open("/Users/.../.ssh/id_rsa")'` 或字符串拼接 `".cl" + "aude"` 可彻底藏起路径字面量。
- **直发原生系统调用**：直接调用 `openat(2)`、`socket(2)`，甚至在 x86_64 上发 32 位 `int 0x80` 系统调用号。

真正的沙箱不再靠猜，而是把强制执行壁垒下沉到不可信进程无法绕过的边界：**宿主机内核 LSM/MAC**、**Linux 命名空间 + `pivot_root`**、**能力虚拟机（Wasm）**，或 **CPU 虚拟化硅片（VT-x / AMD-V + EPT）**。

### 第 0 层白话心智模型（零基础请先读这一段）

在打开任何一行 Rust 代码或系统调用前，先用大白话记住四堵隔离墙到底在干什么：
1. **赛道一 · 进程级 OS 沙箱（`nano-os`）**：进程直接跑在你的宿主机上，但在 `exec` 之前我们交给内核一份不可撤销的规则清单（“只允许写 `--workspace`、锁死 `.git/hooks`、禁止外网”）。之后进程每次伸手碰文件或网卡，都由**宿主机内核**直接判定并返回 `EACCES` / `EPERM`。
2. **赛道二 · Linux 容器（`nano-container`）**：依然共享宿主机 Linux 内核，但给进程套上一套私有视角——自己的根目录（通过 `pivot_root` 切到新 `tmpfs`）、自己的 PID 树（`PID 1` + `PID 2`）、自己的主机名和空网络命名空间。
3. **赛道三 · WebAssembly 虚拟机（`nano-wasm`）**：不可信代码根本不能发起任何操作系统调用。它跑在软件虚拟机里，全部内存就是一块带越界检查的扁平字节数组（线性内存）；它接触文件或打印输出的唯一方式，是调用我们显式注册的 Rust 宿主函数（WASI 对象能力）。
4. **赛道四 · 硬件 MicroVM（`nano-kvm`）**：利用 CPU 的虚拟化硅片（Intel VT-x / AMD-V），在一块隔离内存中拉起**第二个独立的 Linux 内核**。每当客户机内核访问 I/O 端口或未映射物理地址时，CPU 硬件自动暂停客户机（`VMExit`），把控制权交回我们的 Rust `match` 主循环。

### 迷你术语表（全书高频 14 个核心概念）

| 术语 | 大白话含义 |
| :--- | :--- |
| **LSM / MAC** | Linux 安全模块 / 强制访问控制（如 Landlock、macOS Seatbelt）——进程一旦加载就无法撤销或绕过的内核规则。 |
| **SBPL** | Sandbox Profile Language —— macOS Seatbelt 的类 Lisp 策略语言（`(deny default)`），遵循**最后一条匹配规则胜出**。 |
| **Seccomp-BPF** | 加载到 Linux 内核里的微小字节码过滤器，在每次系统调用执行前检查系统调用号与 CPU 架构。 |
| **Namespace 与 `pivot_root`** | Linux 内核用于隔离挂载点/PID/网络的视图；`pivot_root` 把 `/` 切到新 `tmpfs`，再由 `umount2(MNT_DETACH)` 摘掉旧宿主根。 |
| **`SCM_RIGHTS`** | 通过 Unix Domain Socket 跨进程、跨 Linux 网络命名空间传递已打开文件描述符（这里用来传回环 `TcpListener`）的内核机制。 |
| **TOCTOU** | *Time-of-Check to Time-of-Use* —— 检查路径与真正打开文件之间的时间差，攻击者趁机把普通文件换成软链接。 |
| **`setsid` / `pgid`** | 让子进程脱离当前终端并成为新进程组组长（`pgid == pid`），从而用 `kill(-pgid, SIGKILL)` 一次性清零整棵子孙进程树。 |
| **`setrlimit` / `RLIMIT`** | POSIX 按进程生效的内核资源上限，如单文件大小（`RLIMIT_FSIZE`）、地址空间（`RLIMIT_AS`）、进程数（`RLIMIT_NPROC`）。 |
| **`ioctl`** | 通用操作系统设备控制调用，这里用于拉起 Linux 网卡（`SIOCSIFFLAGS`）以及驱动 `/dev/kvm`（`KVM_RUN`）。 |
| **DACL / AppContainer** | Windows NTFS 自主访问控制列表 + 由 Windows 内核强制执行的零能力沙箱 SID。 |
| **WASI 线性内存与 Preopen** | Wasm 客户机用 `(ptr, len)` 偏移量在扁平字节数组中传字符串；预打开句柄 `fd = 3` 是它唯一拥有的目录能力（`--workspace`）。 |
| **PVH** | 现代无 BIOS 的 Linux 直启协议，被 Firecracker、Cloud Hypervisor 和 `nano-kvm` 用于实现 ~100–220 ms 冷启动。 |
| **VMExit 与 EPT** | KVM 客户机触发硬件陷入回到宿主机 VMM 循环（`VMExit`），以及由 CPU 硬件锁死客户机内存边界的扩展页表（`EPT`）。 |
| **`P01`–`P32`** | 记录在 [`catalog/VULNERABILITY_CATALOG.md`](../catalog/VULNERABILITY_CATALOG.md) 中的 32 项确定性沙箱逃逸探针。 |

### Agent 沙箱的 6 块功能积木

所有生产级 AI Coding Agent 沙箱都在解决同样的六个工程问题：

| # | 核心积木 | 拦截的具体威胁 | 在 `nano-sandbox` 中的源码位置 |
| :-: | :--- | :--- | :--- |
| **1** | **工作区与信任交接围栏** | 偷读 `~/.ssh`，或在可写仓库内投毒 `.git/hooks`、`.claude`、`.cursor`、`.vscode`、`.envrc` | `nano-os/src/policy.rs` (`Ch 1`)、`nano-container/src/rootfs.rs` (`Ch C1`)、`nano-wasm/src/wasi.rs` (`Ch W1`) |
| **2** | **白名单环境变量与密钥清洗** | 泄露 `AWS_*` / `ANTHROPIC_API_KEY`，或借 `LD_PRELOAD` / `DYLD_*` / `BASH_ENV` 劫持加载器 | `nano-os/src/env.rs` (`Ch 2`)、`nano-wasm/src/wasi.rs` (`Ch W1`) |
| **3** | **零直连出口代理** | 源码外泄到任意主机，或通过 DNS Rebinding 打云元数据 `169.254.169.254` / 本机回环 | `nano-os/src/proxy.rs` (`Ch 3`)、`nano-os/src/linux.rs` (`Ch 5` `CLONE_NEWNET` + `SCM_RIGHTS`) |
| **4** | **资源限额与孤儿回收** | 死循环、内存炸弹、Fork 炸弹，以及 Agent 退出后继续驻留的后台守护进程 | `nano-os/src/limits.rs` (`Ch 3a`)、`nano-container/src/linux.rs` (`Ch C3`)、`nano-wasm/src/runtime.rs` (`Ch W2`)、`nano-kvm/src/vcpu.rs` (`Ch K2b`) |
| **5** | **内核 / 虚拟机 / 硅片执行墙** | 把第 1–4 块下沉到不可信代码无法伪造或 Hook 的底层边界 | `macos.rs` / `linux.rs` / `windows.rs` · `nano-container` · `nano-wasm` · `nano-kvm` |
| **6** | **对抗性自动化验证** | 防止静默安全退化（如漏写 `umount2`、`store.limiter` 或 `AUDIT_ARCH`） | `bench/run_bench.py`、[`docs/LABS_ZH.md`](LABS_ZH.md)、[`catalog/VULNERABILITY_CATALOG.md`](../catalog/VULNERABILITY_CATALOG.md) |

### 本地测试基线（三端通用）
开始读源码前，先确认你的环境零警告编译并通过全部跨平台单测（包括在 macOS / Windows 上运行 `nano-kvm` 的页表、PVH 与 16550A 串口单元测试）：

```bash
RUSTFLAGS="-D warnings" cargo test --workspace
cargo build --workspace --release
```

---

## 第二部分 — 四类沙箱逐个手搓路线图（与飞书教程第 2–5 章一一对应）

四种沙箱各自独立成节，可直接按需精读；所有偏重的平台 UAPI / FFI / ABI 样板都已抽离到带字母后缀的伴生文件（`5a`、`6a`、`W1a/W1b`、`K2a/K2b`、`K3a`），**每一章核心沙箱文件都在 ~220–360 行左右**。

### 沙箱 1 — 进程级 OS 沙箱（`crates/nano-os` → 二进制 `nano-sandbox`）

![进程级 OS 沙箱工作原理](assets/zh/flow-os.svg)

先读共享控制平面（`Ch 0 → Ch 3a`），再精读你当前操作系统的引擎（`Ch 4`、`5` 或 `6`），最后横向对照另外两个平台：

1. **`Ch 0` — CLI 装配入口（`crates/nano-os/src/main.rs`，231 行）**：`run_cli()` — 解析参数、创建本次运行隔离的 `sandbox_tmp`（`HOME`/`TMPDIR`）、支持 `--explain` 策略透视并分发到原生 OS 引擎。
2. **`Ch 1` — 策略与信任交接锁（`crates/nano-os/src/policy.rs`，285 行）**：`canonicalize_clean()`（绝不解析不可信 `.git` `gitdir:` 指针，堵死 `P08`）、`Policy::protected_paths()`（锁死 `.git/hooks`、`.git/config`、`.claude`、`.cursor`、`.vscode`、`.envrc`），以及 `Policy::is_host_allowed()` + `normalize_request_host()`。
3. **`Ch 2` — 环境变量清洗器（`crates/nano-os/src/env.rs`，192 行）**：`build_clean_env()` + `FORBIDDEN_PASSTHROUGH` — 为什么 `env_clear()` + 白名单永远优于黑名单。
4. **`Ch 3` — 宿主机白名单代理（`crates/nano-os/src/proxy.rs`，322 行）**：`ProxyHandle::start_loopback()`、`spawn_on_listener()`、`handle_socks5()`、`handle_http()`、`connect_authorized()`、`is_forbidden_ip()` — **DNS 解析前**先校验域名白名单，**DNS 解析后**逐一拦截回环、RFC1918、`169.254.169.254` 与 IPv4 映射 IPv6（`::ffff:127.0.0.1`）。
5. **`Ch 3a` — Unix 资源限额与孤儿清理（`crates/nano-os/src/limits.rs`，305 行）**：`apply_child_rlimits()`、`wait_with_lifecycle()`、`check_macos_pgrp_limits()`（`setsid()` + `kill(-pgid, SIGKILL)` 保证零孙进程残留；用 `libproc` `ri_phys_footprint` 弥补 XNU 忽略 `RLIMIT_AS` 的缺陷）。
6. **`Ch 4 / 5 / 6` — 三端原生内核执行墙**：
   - **`Ch 4` — macOS Seatbelt（`crates/nano-os/src/macos.rs`，250 行）**：`generate_sbpl()`、`run()` — 在 `pre_exec` 进程内直调 `sandbox_init()`、禁用硬链接 `(deny file-link)`、并在末尾追加后写优先的 `(deny file-write*)` 只读裁切。
   - **`Ch 5` — Linux Landlock + Seccomp + NetNS（`crates/nano-os/src/linux.rs`，422 行；UAPI/IPC 见 `Ch 5a` `linux_uapi.rs`）**：`run()` → `child_exec()` → `setup_namespaces()`（`CLONE_NEWNET` + 8 字节对齐 `SCM_RIGHTS` 传递监听 FD）→ `apply_landlock()`（兼容 ABI v1–v6，省略设备/FIFO/UNIX 套接字创建位）→ `build_seccomp_bpf()`（首指令 `AUDIT_ARCH` 校验）→ `verify_status()`。
   - **`Ch 6` — Windows AppContainer + Job Objects（`crates/nano-os/src/windows.rs`，356 行；FFI 见 `Ch 6a` `win32.rs`）**：`run()` → `AppContainerGuard`（按次零能力 SID + `PROTECTED_DACL` 三趟只读裁切）→ `create_job_object()` → `spawn_in_appcontainer()`（内部以 `CREATE_SUSPENDED` 挂起创建）→ 严格先 `AssignProcessToJobObject` 再 `ResumeThread`。

- **沙箱 1 检验关卡**：
  - 执行 `./target/release/nano-sandbox --explain --workspace . -- true`，把每条输出规则反查回 `policy.rs` / `macos.rs`。
  - 完成 **[`docs/LABS_ZH.md` 实验 1](LABS_ZH.md#lab-1)**（macOS / Linux / Windows 均可本地运行）。
  - 执行 `python3 bench/run_bench.py --binary ./target/release/nano-sandbox --no-industry`（仅需 Python 标准库，约 10 秒）跑完本地全部逃逸探针。

---

### 沙箱 2 — Linux 容器运行时（`crates/nano-container`，共 888 行纯 `libc`）

![Linux 容器运行原理](assets/zh/flow-container.svg)

拆开看 Docker / `runc` 底层到底在做什么——全仓仅 4 个核心文件：
1. **`Ch C0` — CLI 入口（`main.rs`，154 行）**：`run_cli()`、`ContainerConfig`。
2. **`Ch C1` — 根文件系统与 `pivot_root`（`rootfs.rs`，249 行）**：`setup_and_pivot()` — 先锁 `MS_PRIVATE` 挂载传播、建最小 `tmpfs` 根并只读绑定 `/usr`/`/etc`/`/dev`、给工作区信任交接路径叠加只读重挂、执行真正 `pivot_root` + `umount2("/.oldroot", MNT_DETACH)`（堵死 `chroot` 旧根泄露），并挂载独立 `/proc`。
3. **`Ch C2` — Seccomp-BPF 防火墙（`seccomp.rs`，143 行）**：`build_filter()`、`apply()` — `AUDIT_ARCH` 架构校验（防 32 位 `int 0x80` 绕过）+ 禁 `io_uring`、`ptrace`、`bpf`、`unshare`、`mount`、`TIOCSTI` 与 Socket。
4. **`Ch C3` — 命名空间与 PID 1 编排（`linux.rs`，342 行）**：`run()` → `ns_helper()`（6 个非特权命名空间：`USER|MOUNT|PID|UTS|IPC|NET`）→ `container_pid1()`（回收孤儿僵尸进程；PID 1 退出时内核原子销毁整个 PID 命名空间）→ `exec_payload()`（`PID 2` 施加 `setrlimit` + Seccomp + `execvpe`）。

- **沙箱 2 检验关卡（Linux）**：
  - 完成 **[实验 2（`nano-container`）](LABS_ZH.md#lab-2)**。
  - *跨赛道思考题*：对照 `nano-os/src/linux.rs:build_seccomp_bpf()` 与 `nano-container/src/seccomp.rs:build_filter()` —— 为什么 `nano-os` 有条件放行回环 `AF_INET` 套接字，而 `nano-container` 无条件拒掉 `SYS_socket`？

---

### 沙箱 3 — WebAssembly 能力虚拟机（`crates/nano-wasm`，共 1,460 行，三端通用）

![WebAssembly 能力沙箱原理](assets/zh/flow-wasm.svg)

完全脱离操作系统系统调用的对象能力隔离：
1. **`Ch W0` — CLI 与内置探针（`main.rs`，194 行）**：`run_cli()` 与 `--self-test` 自检框架。
2. **`Ch W1` — 对象能力 WASI 边界（`wasi.rs`，314 行；ABI 见 `Ch W1a` `wasi_abi.rs`；FD 读写见 `Ch W1b` `wasi_fd.rs`）**：
   - `HostState` + `register_wasi()`（5 行核心装配目录）。
   - `resolve_workspace_path()`：严格使用 `symlink_metadata()`（绝不用 `exists()`），拦截 `O_CREAT` 借**悬空软链接**逃出 `--workspace`。
   - 无符号 `guest_ptr(i32) -> usize`、有界 `MAX_OPEN_FDS = 64`、`MAX_STDIO_BYTES = 16 MiB`、统一 8 KiB 栈缓冲、零宿主机环境变量，以及**结构性零网络**（根本不注册任何 Socket 导入函数）。
3. **`Ch W2` — 燃料表与内存限制运行时（`runtime.rs`，279 行）**：`run_module()`、`store.limiter(...)`、确定性 `wasmi` Fuel 计量，以及手工汇编的 `probe_noop`、`probe_infinite_loop`、`probe_memory_bomb`。

- **沙箱 3 检验关卡（macOS / Linux / Windows）**：
  - 完成 **[实验 3（`nano-wasm`）](LABS_ZH.md#lab-3)**。

---

### 沙箱 4 — 硬件虚拟化 MicroVM（`crates/nano-kvm`，共 1,644 行，零外部 VMM 依赖）

![硬件 MicroVM 工作原理](assets/zh/flow-kvm.svg)

严格按章节编号顺序阅读（`K0 → K1 → K2 → K3`）：
1. **`Ch K0` — CLI 入口（`main.rs`，228 行）**：`run_cli()` — 裸机教学模式（`--mode self-test`、`escape-probe`）vs `--mode linux` PVH 真实内核启动。
2. **`Ch K1` — 客户机内存与 64 位页表（`guest.rs`，124 行）**：`write_long_mode_page_tables()`（`PML4 → PDPT → PD` 2 MiB 恒等映射）与手工编码的 x86_64 机器码探针，用于实测 `VMExit` 延迟及失败关闭的 MMIO / I/O 端口拦截。
3. **`Ch K2` — Hypervisor 装配与 `KVM_RUN` 主循环（`kvm.rs`，335 行；UAPI/RAII 见 `Ch K2a` `kvm_uapi.rs`；vCPU 与看门狗见 `Ch K2b` `vcpu.rs`）**：
   - `run_guest()`（2 MiB 裸机长模式虚拟机，带失败关闭的 `KVM_EXIT_MMIO` / `KVM_EXIT_IO` 拦截）。
   - `run_linux_pvh()`（128 MiB `MADV_HUGEPAGE` 内存、`IRQCHIP` + `PIT2`、PVH 启动、COM1 串口、快速 i8042 复位、`SIGUSR1` `KvmWatchdog`）。
4. **`Ch K3` — 无 BIOS 的 PVH Linux 直启与 16550A 串口（`linux_boot.rs`，321 行；串口见 `Ch K3a` `uart.rs`）**：
   - `load_pvh_linux_from_files()` 直接从 `File` 流式读取 `PT_LOAD` 段写入客户机 RAM（省去 ~45 MiB 宿主机堆副本），解析 `XEN_ELFNOTE_PHYS32_ENTRY`，并编码 56 字节 `hvm_start_info` + E820 内存图 + `initramfs` 模块。
   - `Uart16550`（`uart.rs`）以具名 16550A 寄存器模拟 COM1（`0x3F8..=0x3FF`），单测在三端均可本地运行。
5. **`Ch K4` — 虚拟机快照保存与 CoW 热恢复（`snapshot.rs`，408 行）**：
   - 当 Guest 在 COM1 输出 `NANO_SNAPSHOT_READY` 标记时暂停并序列化 `mem.bin` + `state.bin`（含 IRQCHIP、PIT2、`kvmclock`、`REGS`/`SREGS`、`XSAVE`/`XCRS`、`LAPIC`、`MSRS`、`VCPU_EVENTS`、`MP_STATE` 与串口寄存器）；热恢复时经 `MAP_PRIVATE` 写时复制映射 `mem.bin`，并与冷启 100% 共用 `run_linux_loop()`（嵌套 `/dev/kvm` 下实测 `111 ms / 68 MiB → 39 ms / 12 MiB`）。

- **沙箱 4 检验关卡**：
  - **macOS / Windows**：运行 `cargo test -p nano-kvm`，本地验证页表、PVH 引导结构体与 `Uart16550` 单测。
  - **Linux x86_64（`/dev/kvm`）**：运行 `./target/release/nano-kvm --mode self-test --iters 10000`，再完成 **[`docs/LABS_ZH.md` 实验 4](LABS_ZH.md#lab-4)**。

---

## 第三部分 — 一线性能优化实战复盘

![nano-os 三端内核拦截管线与 nano-kvm 硬件 VMExit 闭环](assets/zh/arch-defense-kvm.svg)

### 实战复盘 A：把 MicroVM Linux 启动压低 6.7×（`730.9 ms / 109 MiB → 109.0 ms / 66.3 MiB`）
现代 MicroVM（`Firecracker`、`Cloud Hypervisor`、`nano-kvm`）跳过古老的 16 位 BIOS 和实模式 `bzImage` 引导，直接采用 **PVH（`CONFIG_PVH=y`）直启协议**：VMM 加载未压缩的 ELF64 `vmlinux`，在低端内存（`0x7000`）写好 `hvm_start_info`，然后以 32 位平坦保护模式（`CR0.PE=1, PG=0`，`EBX = &hvm_start_info`）直接跳入内核入口。

我们第一版在 GitHub Actions `/dev/kvm` 上跑通的 PVH 启动耗时 `730.9 ms`、峰值 RSS `109 MiB`。剖析后定位出三个经典 VMM 性能坑：
1. **`kb_wait()`（`IN 0x64`）白白丢掉 ~595 ms**：未处理的端口 `0x64` 返回浮空总线 `0xFF`，导致 `I8042_STR_IBF`（`bit 1`）恒为高电平，迫使 Linux `reboot=k` 在硬件 `VMExit` 边界上空转 **65,536 次**。改为返回 `0x00` 瞬间砍掉近 600 ms（可在实验 4 亲手复现！）。
2. **宿主机堆白占 ~45 MiB RSS**：`std::fs::read(vmlinux)` 在 `KVM_RUN` 期间在宿主机堆上保留了一份完整未压缩内核副本。改为直接从 `File` 流式读入 Guest RAM（`linux_boot.rs`）后，RSS 从 `109 MiB` 降到 `66.3 MiB`。
3. **CMOS RTC 轮询（`IN 0x71`）与 EPT 缺页**：端口 `0x71` 返回 `0x00` 清掉 `RTC_UIP`/`RTC_VRT` 标志位，同时用 `MADV_HUGEPAGE`（`kvm_uapi.rs`）减少嵌套 EPT 违例。

![赛道四 KVM 硬件 MicroVM 同内核 Linux PVH 对比](assets/zh/eval-kvm.svg)

### 实战复盘 B：Sightglass Wasm —— 解释器 vs JIT 的量化权衡

![赛道三 官方 Sightglass WebAssembly 运行时对比](assets/zh/eval-wasm.svg)

在官方 Bytecode Alliance **Sightglass**（`noop`、`bz2`、`pulldown-cmark`、`rust-json`）上同台实测 `nano-wasm`、`wasmtime`、`wazero` 与 `wasmer`，把经典虚拟机权衡彻底量化：
- **高频短任务调用（`sg/noop`）**：`nano-wasm`（`1.31 ms`、`3.1 MiB` RSS、`1.5 MiB` 二进制）跳过 Cranelift JIT 初始化，领先 `wasmtime`（`9.33 ms`）**7.1×**、领先 `wasmer`（`32.14 ms`）**24.5×**。
- **持续重算力任务（`bz2`/`cmark`/`json`）**：Cranelift JIT 摊薄了编译开销，在 Linux 上反超 **3.6×–4.5×**（均值 `44 ms` vs `197 ms`），在 macOS arm64 上反超 **6×–7×**；纯解释器 `nano-wasm` 则与 Go `wazero`（Linux `215 ms`）打平。

---

## 第四部分 — Agent Infra 生产选型与 12 道沙箱高频面试题

### 生产环境四类范式选型表

| Agent 业务负载 | 推荐隔离范式 | 核心选型依据 |
| :--- | :--- | :--- |
| 本地 AI Coding Agent（`git`、`cargo`、`pytest`、`npm`） | **赛道一 · `nano-os`** | 毫秒级冷启、万文件 `fio`/`git` 裸机级 I/O、Linux/macOS/Windows 三端原生安全 |
| Linux CI 构建 / 短生命周期多租户工具执行器 | **赛道二 · `nano-container`** | 独立 `/proc` 与根文件系统、PID 1 原子回收、~4.4 ms 启动（快于 Docker 37×） |
| 不可信用户插件、格式化器、短算子 Serverless | **赛道三 · `nano-wasm`** | 三端确定性执行、精确指令 Fuel 与字节级内存上限、结构性零网络 |
| 需防御宿主机内核 0-day 的高对抗多租户代码 | **赛道四 · `nano-kvm` / Firecracker / Cloud Hypervisor**（或 **gVisor**） | 独立客户机 Ring-0 内核 + 硬件 VT-x/EPT（或用户态 Sentry 内核） |

### 12 道高频 Agent Sandbox 与 Infra 面试真题（含 Staff 级追问）

每道题均来自 2025–2026 真实生产事故与一线 Staff 级系统追问，并直接映射到本仓可验证的源码：

1. **为什么“只允许写入工作区”依然会导致宿主机 RCE？**
   *信任交接逃逸*：代码工作区包含宿主机开发工具在 Agent 退出后**无沙箱执行**的文件（`.git/hooks`、`.git/config`、`.claude`、`.cursor`、`.vscode`、`.envrc`）。即便这些路径尚不存在，也必须在启动前锁为只读。*Staff 追问*：静态黑名单永远覆盖不了构建脚本（`Makefile`、`build.rs`、`package.json`），因此云端 Agent Infra 会把写操作隔离在 **CoW Worktree / 快照**中，并经人工或 CI Diff 审核后才晋升。
   → 参考源码：`nano-os/src/policy.rs` · [实验 1](LABS_ZH.md#lab-1)。

2. **出口代理如何同时防住 DNS Rebinding 与云元数据 SSRF（`169.254.169.254`）？**
   在解析 DNS **之前**先用白名单校验请求域名；由宿主机代理完成单次 DNS 解析；对返回的**每一个** IP 逐一拒绝回环、RFC1918、CGNAT（`100.64.0.0/10`）、链路本地（`169.254.0.0/16`）、IPv6 ULA（`fc00::/7`，涵盖 AWS IPv6 IMDS `fd00:ec2::254`）与 IPv4 映射 IPv6（`::ffff:127.0.0.1`），随后直接拨号已校验的 `SocketAddr`。*Staff 追问*：双栈云 VPC 还须拦截 NAT64（`64:ff9b::/96`）；记住不透明 `CONNECT` 隧道看不到内层 HTTP `Host` 头（CDN 域前置）；生产中可把代理升级为**宿主机凭证注入代理**，让沙箱内存里彻底没有 API 密钥。
   → 参考源码：`nano-os/src/proxy.rs:connect_authorized()`、`is_forbidden_ip()`。

3. **在 Linux 上，为什么光设置 `HTTP_PROXY` 环境变量防不住恶意进程直连外网？**
   沙箱内进程直接删掉 `HTTP_PROXY` 就能对任意公网 IP 调 `connect()`。解法是将子进程放进 `CLONE_NEWNET`（只有 `lo`，零外部路由），并通过 `SCM_RIGHTS` 把回环 `TcpListener` 的 FD 传回宿主机代理——结构上不可能绕过，且避开了 `SECCOMP_RET_USER_NOTIF` 的 TOCTOU 竞态。*Staff 追问*：在 Ubuntu 24.04+ 上若 AppArmor 限制了非特权 userns，必须严格失败关闭（防止静默退回宿主网络）；多租户云集群通常用 `veth` + `nftables`/eBPF（`cgroup_skb`）或 `AF_VSOCK` / 绑定挂载 `AF_UNIX` 代理强制出口。
   → 参考源码：`nano-os/src/linux.rs:setup_namespaces()`、`nano-os/src/linux_uapi.rs:send_handshake()`。

4. **为什么 `chroot` 对容器不安全？只调用 `pivot_root` 就够了吗？**
   `chroot` 仍可通过已打开的目录 FD 或 `..` 穿越逃回宿主机根；`pivot_root` 必须先做 `MS_REC | MS_PRIVATE` 传播锁定，并把宿主机根换挂到 `/.oldroot` —— 在调用 `umount2("/.oldroot", MNT_DETACH)` 之前整块宿主机硬盘依然活着（现代 `runc` 采用 `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)` 避免创建 `/.oldroot`）。*Staff 必考坑*：`MNT_DETACH` 是延迟卸载，**不会吊销已经打开且指向旧根的文件描述符**（`CVE-2024-21626` 同类漏洞）——`exec` 前务必落实 `O_CLOEXEC` / `close_range()`。
   → 参考源码：`nano-container/src/rootfs.rs:setup_and_pivot()` · [实验 2](LABS_ZH.md#lab-2)。

5. **Linux 容器超时退出时，如何保证零后台孤儿/僵尸进程残留？**
   在 `CLONE_NEWPID` 中先 `fork` 出专职**容器 PID 1**，由它派生业务负载作为 `PID 2` 并持续回收被收养的僵尸进程。当 `PID 1` 正常退出或收到宿主机看门狗的 `SIGKILL` 时（注意：PID 1 会忽略来自*自身 PID 命名空间内部*的未捕获信号），内核会原子杀死该命名空间里的全部进程。*Staff 追问*：生产 OCI 运行时还会叠加 **cgroup v2 `cgroup.kill`** / `cgroup.freeze` + `cgroup.events`（`populated 0`），即使脱离 PID 命名空间也能零竞态清场。
   → 参考源码：`nano-container/src/linux.rs:container_pid1()`。

6. **什么是 Seccomp-BPF 的 32 位 `int 0x80` 与 `x32` ABI 绕过？如何彻底封堵？**
   Linux x86_64 内核默认接受传统 32 位系统调用（`int 0x80`，`AUDIT_ARCH_I386`），其系统调用号表与 64 位完全不同，因此 BPF 过滤器第 0 条指令必须校验 `seccomp_data.arch == AUDIT_ARCH_X86_64`。*经典 Staff 杀手锏*：光查 `AUDIT_ARCH_X86_64` **挡不住 `x32` ABI**（调用号带高位 `nr | 0x40000000`，在开启 `CONFIG_X86_X32_ABI=y` 的内核上仍上报 `AUDIT_ARCH_X86_64`）——生产黑名单必须同时拒绝 `nr >= 0x40000000`，而更优的生产实践是采用**默认拒绝的系统调用白名单**。
   → 参考源码：`nano-os/src/linux.rs:build_seccomp_bpf()`、`nano-container/src/seccomp.rs:build_filter()`。

7. **为什么 Linux 下 `RLIMIT_AS`/`RLIMIT_NPROC` 无法规模化？macOS 和 Windows 又需要什么不同原语？**
   在 Linux 上，`RLIMIT_AS` 限制的是*虚拟*地址空间（会误杀 V8/Go/JVM 预留的保护页）且按单进程计算，而 `RLIMIT_NPROC` 按*宿主机 UID* 计算（并发多沙箱会互相撞死）——生产 Linux **必须**使用 **cgroup v2**（`memory.max`、`memory.swap.max=0`、`pids.max`、`cpu.max`）。在 macOS 上，XNU 对 `mmap` 静默忽略 `RLIMIT_AS`，须通过 `libproc` 监控 `ri_phys_footprint`（注意轮询存在微小竞态且子进程调 `setsid()` 可脱离进程组）。在 Windows 上，必须以 `CREATE_SUSPENDED` 挂起创建，防止子进程在 `AssignProcessToJobObject` 之前抢先派生孙进程。
   → 参考源码：`nano-os/src/limits.rs`、`nano-os/src/windows.rs`。

8. **WASI 处理 `O_CREAT` 时为何必须用 `symlink_metadata()` 而不是 `Path::exists()`？生产环境还剩什么竞态？**
   工作区里的**悬空软链接**（`link -> /etc/pwned`）会让 `exists()` 返回 `false`，诱使天真代码回退去规范化父目录，导致 `O_CREAT` 越权在工作区外创建文件；`symlink_metadata()` 直接检查软链接条目本身并拒绝。*Staff 追问*：共享目录下“先检查后打开”仍有 **TOCTOU 软链接掉包竞态**——生产运行时通过 Linux `openat2(dirfd, rel, RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` + `O_NOFOLLOW` 或 `cap-std` 逐级 `openat` 彻底消除。
   → 参考源码：`nano-wasm/src/wasi.rs:resolve_workspace_path()`。

9. **只靠确定性 Wasm 指令燃料（Fuel）计量，能防住 DoS 攻击吗？**
   不能。Fuel 统计的是*指令条数*而非内存字节：单条 `memory.grow(65535)` 指令只耗 ~1 点 Fuel 就能直接申请 4 GiB 内存，而且 Fuel 管不住**宿主函数调用的挂钟耗时**、**JIT 编译炸弹**或 `table.grow`。生产运行时必须组合内存与表项限制器（`ResourceLimiter`）、有界宿主 stdio/FD 缓冲、**Epoch 中断**（Wasmtime 等 JIT 引擎的低开销挂钟抢占）以及 AOT / 有界编译。
   → 参考源码：`nano-wasm/src/runtime.rs:run_module()` · [实验 3](LABS_ZH.md#lab-3)。

10. **为什么同样是万文件 Git 仓库，OS 级沙箱、gVisor 与 Windows AppContainer 的 I/O 性能会差一个数量级？**
    每一层文件系统边界都有其物理代价：Linux Landlock / macOS Seatbelt 内联运行在宿主机内核 VFS 里（零额外跳数）；gVisor 每次 `stat()`/`open()` 都要穿过用户态 Sentry + Gofer IPC（付出数倍至数十倍元数据税来换取防御宿主内核 0-day；新版 gVisor DirectFS 可大幅缩小差距，正如 MicroVM 也在权衡 `virtio-fs` FUSE 开销 vs `virtio-blk` ext4）；Windows 临时 AppContainer 的慢来自按次创建临时 SID 与递归 `O(N)` 改写/回滚万文件 NTFS DACL（生产通过常驻工作区 SID 或 Hyper-V 规避）。

11. **MicroVM（如 Firecracker、Cloud Hypervisor）如何实现百毫秒级冷启动？云平台又怎么压到 `<10 ms`？**
    冷启动依靠无 BIOS 的 **PVH（`CONFIG_PVH=y`）直启**（或 x86_64 `boot_params` zero-page）：直接加载未压缩 ELF64 `vmlinux` 到客户机 RAM，写好 `hvm_start_info` + E820 图 + `initramfs`，以保护模式直跳 `XEN_ELFNOTE_PHYS32_ENTRY`。*Staff 级两大生产支柱*：**（a）`jailer` 隔离**把宿主机 VMM 进程自身沙箱化（`chroot`/Seccomp/非特权 UID/cgroups），因为设备模拟层是头号虚拟机逃逸攻击面；**（b）快照热恢复（Snapshot Restore）** 借 CoW `mmap` + `userfaultfd` 按需缺页实现 `<10 ms` 热启，同时必须配合 **`vmgenid` / CSPRNG 重新播种**，防止克隆出来的虚拟机复用相同随机数状态。
    → 参考源码：`nano-kvm/src/linux_boot.rs:load_pvh_linux_from_files()`、`nano-kvm/src/snapshot.rs`。

12. **为什么仅仅 1 个未模拟的旧 I/O 端口字节（`IN 0x64`）就能把 MicroVM 端到端启动拖慢数百毫秒？**
    在端到端启动退出的 **`reboot=k` 关机复位阶段**，Linux 调用 `kb_wait()` 轮询端口 `0x64` 最多 65,536 次，等待 `I8042_STR_IBF`（`bit 1`）清零。返回浮空总线 `0xFF` 会让 `bit 1` 一直保持高电平，引爆 65,536 次硬件 `VMExit` 往返（物理机裸金属放大约 `+100–150 ms`，嵌套 KVM 下可放大到 `+550–600 ms`）。返回 `0x00` 第一次读取即结束——而保持极简且精确的模拟设备面本身也是一条核心安全不变量。
    → 参考源码：`nano-kvm/src/kvm.rs:run_linux_pvh()` · [实验 4](LABS_ZH.md#lab-4)。
