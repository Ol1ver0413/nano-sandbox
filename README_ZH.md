<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
  <img alt="nano-sandbox — 纯 Rust 从零手搓全部四类 AI Agent 沙箱" src="docs/assets/hero-light.svg" width="760">
</picture>

<br/>

[![Rust 2021](https://img.shields.io/badge/Rust-2021-C2410C?style=flat-square&labelColor=27272A)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/OS-Linux%20%7C%20macOS%20%7C%20Windows-047857?style=flat-square&labelColor=27272A)](#30-秒上手体验)
[![Pure libc](https://img.shields.io/badge/Kernel%20%26%20KVM-Pure%20libc-6D28D9?style=flat-square&labelColor=27272A)](#架构与模块组装)
[![4 Paradigms](https://img.shields.io/badge/Isolation-4%20Layers-B45309?style=flat-square&labelColor=27272A)](#分类业界基准实测)

<p>
  <a href="#架构与模块组装"><b>架构与模块</b></a> &nbsp;·&nbsp;
  <a href="#30-秒上手体验"><b>30 秒上手</b></a> &nbsp;·&nbsp;
  <a href="#分类业界基准实测"><b>分类基准</b></a> &nbsp;·&nbsp;
  <a href="docs/STUDY_GUIDE_ZH.md"><b>学习手册</b></a> &nbsp;·&nbsp;
  <a href="docs/LABS_ZH.md"><b>破防实验</b></a> &nbsp;·&nbsp;
  <a href="README.md"><b>English</b></a>
</p>

<p>
  <img src="docs/assets/feishu-logo.svg" width="16" height="16" align="absmiddle" alt="Feishu" />&nbsp;
  <a href="https://icnuvcafo3b9.feishu.cn/docx/T7dDdzuugoaYKQx1L7pcO7d3n6f"><b>飞书中文教程：从零手搓 AI Agent 沙箱</b></a>
</p>

</div>

---

| Crate | 底层隔离墙 | 原生支持系统 | 冷启动 (p50) | 核心引擎 |
| :--- | :--- | :--- | ---: | ---: |
| **[`nano-os`](crates/nano-os/src/)**（`nano-sandbox`） | Landlock · Seatbelt · AppContainer | Linux · macOS · Win | **2.29 ms** Linux / **11.41 ms** macOS | 250–422 行 |
| **[`nano-container`](crates/nano-container/src/)** | 6 命名空间 · `pivot_root` · PID 1 | Linux | **4.35 ms** | 342 行 |
| **[`nano-wasm`](crates/nano-wasm/src/)** | WASI 能力虚拟机 · Fuel · Limiter | Linux · macOS · Win | **1.31 ms**（Sightglass `noop`） | 314 行 |
| **[`nano-kvm`](crates/nano-kvm/src/)** | `/dev/kvm` VT-x / EPT · Linux PVH | Linux x86_64 | **108.96 ms**（真实 Linux） | 335 行 |

---

## 架构与模块组装

在应用层写路径检查（`if path.contains(".ssh")`）永远挡不住软链接、脚本解释器和原生系统调用。真正的 AI Agent 沙箱由 **4 个共享安全控制模块**（`policy` → `env` → `proxy` → `limits`）装配而成，并在执行前把强制壁垒下沉到 **不可绕过的操作系统内核、虚拟机或 CPU 虚拟化硅片**。

![Agent 沙箱模块化组装架构](docs/assets/zh/arch-modules.svg)

![信任边界切在哪一层：四类隔离范式纵切对比](docs/assets/zh/arch-paradigms.svg)

### 教科书级源码目录（核心章节约 `250–360 行`，内置 `// Why:` 源码导读注释）

纯平台 UAPI / FFI / ABI 样板代码（`linux_uapi`、`win32`、`wasi_abi`、`wasi_fd`、`kvm_uapi`、`vcpu`、`uart`）全部拆到带字母后缀的伴生文件中，确保每一章核心沙箱逻辑都能一口气从头读到尾，并与学习手册、飞书教程的章节编号一一对应：

```text
crates/
├── nano-os/src/          # 沙箱 1 · 进程级 OS 沙箱（产物 `nano-sandbox`）
│   ├── main.rs     (231) # Ch 0  · CLI 装配入口与临时 HOME/TMPDIR
│   ├── policy.rs   (285) # Ch 1  · 路径规范化 + 信任交接锁（.git/hooks）
│   ├── env.rs      (192) # Ch 2  · env_clear() 白名单（剥离密钥与 LD_PRELOAD）
│   ├── proxy.rs    (322) # Ch 3  · 宿主机出口代理（DNS 前白名单 + 抗 SSRF）
│   ├── limits.rs   (305) # Ch 3a · 看门狗、rlimits、libproc 与 kill(-pgid)
│   ├── macos.rs    (250) # Ch 4  · 进程内 Seatbelt sandbox_init() + 只读锁
│   ├── linux.rs    (422) # Ch 5  · Landlock + Seccomp + NetNS（+ 5a uapi）
│   └── windows.rs  (356) # Ch 6  · AppContainer + PROTECTED_DACL + Jobs（+ 6a）
│
├── nano-container/src/   # 沙箱 2 · 无守护进程 Linux 容器（888 行纯 libc）
│   ├── rootfs.rs   (249) # Ch C1 · MS_PRIVATE + tmpfs + pivot_root + umount2
│   ├── seccomp.rs  (143) # Ch C2 · AUDIT_ARCH 校验（防 int 0x80）+ 调用墙
│   └── linux.rs    (342) # Ch C3 · 6 非特权命名空间 + PID 1 + PID 2
│
├── nano-wasm/src/        # 沙箱 3 · WebAssembly 能力虚拟机（零网络）
│   ├── wasi.rs     (314) # Ch W1 · fd=3 预打开 + symlink_metadata（+ W1a/1b）
│   └── runtime.rs  (279) # Ch W2 · Fuel 燃料表 + ResourceLimiter + 探针
│
└── nano-kvm/src/         # 沙箱 4 · 零依赖 Linux /dev/kvm MicroVM（444 KiB）
    ├── guest.rs    (124) # Ch K1 · 64 位恒等页表 + 硬件逃逸探针
    ├── kvm.rs      (393) # Ch K2 · Hypervisor 与共享 KVM_RUN 闭环（+ K2a/K2b）
    ├── linux_boot.rs (321)# Ch K3 · 无 BIOS 的 PVH Linux 直启（+ K3a uart）
    └── snapshot.rs (408) # Ch K4 · VM 快照保存与 CoW MAP_PRIVATE 热恢复
```

<details>
<summary><b>深入拦截墙内部：nano-os 三端拦截管线与 nano-kvm VMExit 闭环</b></summary>

![nano-os 三端内核拦截管线与 nano-kvm 硬件 VMExit 闭环](docs/assets/zh/arch-defense-kvm.svg)

</details>

---

## 30 秒上手体验

`cargo build --workspace --release`（Rust 1.82+）在 macOS、Linux、Windows 上均可一键零警告编译。
- **macOS 与 Windows**：本地原生直接运行 **`nano-sandbox`**（`crates/nano-os`）和 **`nano-wasm`**；执行 `cargo test --workspace` 可运行全部跨平台单元测试（包含 `nano-kvm` 页表、PVH 结构体与 16550A 串口测试）。*（赛道二需 Linux / WSL2；赛道四需 x86_64 Linux + `/dev/kvm`，不支持 Apple Silicon。）*
- **Linux**：原生运行全部 4 个赛道（`nano-kvm` 需 x86_64 `/dev/kvm`）。

```bash
git clone https://github.com/Ol1ver0413/nano-sandbox.git && cd nano-sandbox
cargo build --workspace --release

# 1. 进程级 OS 沙箱（macOS / Linux）—— 内核实时拦死 $HOME、.git/hooks，并彻底清洗密钥
./target/release/nano-sandbox --workspace . -- ls "$HOME"
# -> ls: /Users/...: Operation not permitted

./target/release/nano-sandbox --workspace . -- touch .git/hooks/pre-commit
# -> touch: .git/hooks/pre-commit: Operation not permitted

ANTHROPIC_API_KEY=sk-fake ./target/release/nano-sandbox --workspace . -- env | grep -c ANTHROPIC_API_KEY || true
# -> 0

# 2. WebAssembly 能力沙箱（三端通用）—— 确定性 Fuel 燃料表与 2 MiB 内存熔断
./target/release/nano-wasm --self-test
# -> probe_noop         : Exited(0) (fuel=2, ~430 us)
# -> probe_infinite_loop: OutOfFuel (fuel=49999, ~200 us)
# -> probe_memory_bomb  : Trapped("wasm `unreachable` instruction executed") (fuel=6, ~70 us)

# 3. Linux 容器与硬件 MicroVM（Linux）
./target/release/nano-container --workspace . --hostname sandbox-demo -- sh -c 'echo "host=$(uname -n) pid=$$"; ls /'
./target/release/nano-kvm --mode self-test --iters 10000
```

```powershell
# Windows (PowerShell)：AppContainer 拒绝访问 %USERPROFILE% + Wasm 自检原生运行
.\target\release\nano-sandbox.exe --workspace . -- cmd /c dir "$env:USERPROFILE"
.\target\release\nano-wasm.exe --self-test
```

> **动手学习路线**：直接阅读 **[飞书中文从零手搓沙箱教程](https://icnuvcafo3b9.feishu.cn/docx/T7dDdzuugoaYKQx1L7pcO7d3n6f)**（图解原理 + 代码精讲 + 课后作业），按 **[`docs/LABS_ZH.md`](docs/LABS_ZH.md)** 亲手删掉 1 行防线见证逃逸（实验 1 & 3 在 macOS/Linux/Windows 10 分钟跑完），或系统研读 **[`docs/STUDY_GUIDE_ZH.md`](docs/STUDY_GUIDE_ZH.md)**（零基础心智模型 → 3 天源码路线图 → 12 道 Staff 级 Agent Sandbox 面试真题）。

---

## 分类业界基准实测

不同隔离层解决的是不同的威胁模型——**我们绝不把 OS 沙箱、容器、Wasm 虚拟机和 KVM MicroVM 混在一张图或同一排行榜里硬比**。每个 Crate 仅在其所属的同类赛道内，使用业界公认基准集进行实测（`bench/data/*.json`，三端真实 CI 采集）。

### 赛道一 · 进程级 OS 沙箱（`crates/nano-os`）

严格对标同属 OS 进程级的沙箱（`bwrap`、`nono`、`firejail`、`Anthropic srt`、`agent-safehouse`），实测 32 项 `agent-escape-bench`（AEB）对齐探针（`D1–D4`，对手未承诺的能力客观标注为 `OOS` 不扣分）、冷启动、万文件 Git 仓库、`fio --direct=1` 与 `sysbench cpu`。

![赛道一 进程级 OS 沙箱同类实测对比](docs/assets/zh/eval-os.svg)

- **Linux（`x86_64`）**：**28/28（100%）**，**2.29 ms** 冷启动（快于 `bwrap` **2.9×**、快于 `nono` **11×**、快于 `srt` **130×**），`fio` **8,544 IOPS** 与 `sysbench` **1,439 ev/s**（与裸机零折损持平）。
- **macOS（`arm64`）**：**26/26（100%）**，**11.41 ms** 冷启动，**1.7 MiB** RSS（快于 `srt` **12.5×**、快于 `agent-safehouse` **77×**）。
- **诚实边界**：共享宿主机操作系统内核（无法防御未知内核 0-day）。Windows 上 AppContainer 达到 **17/17（100%）** 与 **36.0 ms** 冷启动，但按次递归改写万文件 NTFS ACL 会导致万文件扫描慢 **8.4×**（`4.66 s` vs 裸机 `0.55 s`）。

<details>
<summary><b>展开赛道一完整数据表（Linux · macOS · Windows）</b></summary>

| 平台与同赛道对手 | 职责内安全拦截 | AEB 子集 | `U03 git` | 冷启动 p50 | 万文件扫描 / `git` | 峰值 RSS |
| :--- | :---: | :---: | :---: | ---: | ---: | ---: |
| **Linux · `nano-os`** | **28/28 (100%)** | **14/14** | OK | **2.29 ms** | **165 / 21.9 ms** | **2.2 MiB** |
| Linux · `bwrap (strict)` | 17/18 (94% · `D2/D4 OOS`) | 14/14 | OK | 6.56 ms | 156 / 26.4 ms | 2.0 MiB |
| Linux · `nono v0.84 (strict)` | 12/21 (57% · `D3/D4 OOS`) | 8/14 | **FAIL** | 25.88 ms | 200 / FAIL | 19.1 MiB |
| Linux · `firejail (strict)` | 16/21 (76% · `D3/D4 OOS`) | 12/14 | OK | 38.56 ms | 180 / 39.0 ms | 3.3 MiB |
| Linux · `Anthropic srt (strict)` | 21/21 (100% · `D3/D4 OOS`) | 10/14 | OK | 296.51 ms | — | 82.0 MiB |
| **macOS · `nano-os`** | **26/26 (100%)** | **13/13** | OK | **11.41 ms** | **248 / 50.1 ms** | **1.7 MiB** |
| macOS · `nono v0.84 (strict)` | 12/19 (63% · `D3/D4 OOS`) | 8/13 | **FAIL** | 99.36 ms | 309 / FAIL | 14.3 MiB |
| macOS · `Anthropic srt (strict)` | 16/19 (84% · `D3/D4 OOS`) | 9/13 | OK | 143.48 ms | — | 74.0 MiB |
| macOS · `agent-safehouse (strict)` | 17/19 (90% · `D3/D4 OOS`) | 10/13 | OK | 880.64 ms | 1,131 / 1,017 ms | 6.7 MiB |
| **Windows · `nano-os` (AppContainer)** | **17/17 (100%)** | **9/9** | OK | **35.96 ms** | **4,656 ms** *(裸机 0.55 s)* | — |

</details>

---

### 赛道二 · Linux 容器运行时（`crates/nano-container`）

严格对标 Linux 容器运行时（`Docker 28 runc strict --init`、`Google gVisor runsc`），实测逃逸拦截、冷启动、万文件 `git status`、`fio --direct=1` 与 `sysbench cpu`。

![赛道二 Linux 容器运行时同类实测对比](docs/assets/zh/eval-container.svg)

- **启动与仓库元数据**：**4.35 ms** 冷启动（快于 Docker `160 ms` **37×**、快于 gVisor `195 ms` **45×**），万文件 `git status` **23.9 ms**（快于 gVisor `494 ms` **21×**），`fio`（**8,396 IOPS**）与 `sysbench`（**1,438 ev/s**）保持裸机水平。
- **诚实边界**：`nano-container` 省略了 OCI 镜像层且共享宿主机内核。`Docker` 提供完整镜像生态；`gVisor` 付出 `5.1×` 扫描 / `21×` git 元数据代价，正是为了用用户态 Sentry 内核防御**未知宿主机内核 0-day**。

<details>
<summary><b>展开赛道二完整数据表（Linux 容器运行时）</b></summary>

| Linux 容器对手 | 职责内安全拦截 | AEB 子集 | 冷启动 p50 | 万文件扫描 / `git` | `fio 4K` (`--direct=1`) | `sysbench cpu` | 防宿主内核 0-Day？ |
| :--- | :---: | :---: | ---: | ---: | ---: | ---: | :---: |
| **`nano-container`** | **28/28 (100%)** | **14/14** | **4.35 ms** | **160 / 23.9 ms** | **8,396 IOPS** | **1,438 ev/s** | 否（共享内核） |
| **`Docker 28 (runc strict --init)`** | 26/28 (93%) | 14/14 | 159.73 ms | 361 / 175.9 ms | 8,227 IOPS | 1,440 ev/s | 否（共享内核） |
| **`Docker + gVisor (runsc)`** | 27/28 (96%) | 14/14 | 194.85 ms | 1,361 / 494.0 ms | *忽略 O_DIRECT* | 1,414 ev/s | **是（Sentry 内核）** |

</details>

---

### 赛道三 · WebAssembly 运行时（`crates/nano-wasm`）

严格对标 Wasm 同类引擎（`wasmtime v52.0.1`、`wazero v1.12.0`、`wasmer v7.6.0`），使用 **Bytecode Alliance 官方 `sightglass`** 基准集（`noop`、`bz2`、`pulldown-cmark`、`rust-json`）叠加 `W01–W04` 燃料、内存与 WASI 逃逸探针。

![赛道三 官方 Sightglass WebAssembly 运行时对比](docs/assets/zh/eval-wasm.svg)

- **短任务冷启与体积**：`sg/noop` **1.31 ms**（快于 `wasmtime` **7.1×**、快于 `wasmer` **24.5×**），二进制仅 **1.5 MiB**（小于 `wasmtime` **42×**），峰值 RSS **3.1 MiB**，**4/4** 安全探针全过。
- **诚实边界**：持续 CPU 重计算（`bz2`/`cmark`/`json`）下，Cranelift JIT（`wasmtime 44 ms`、`wasmer 54 ms`）在 Linux 上快 **3.6×–4.5×**（macOS arm64 快 **6×–7×**）；纯解释器 `nano-wasm`（`197 ms`）与 Go `wazero`（`215 ms`）打平。

<details>
<summary><b>展开赛道三完整数据表（官方 Sightglass · Linux x86_64）</b></summary>

| Wasm 运行时 | `W01–W04` | `sg/noop` | `sg/bz2` | `sg/cmark` | `sg/json` | 峰值 RSS | 二进制体积 |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`nano-wasm`（`wasmi` 解释器）** | **4/4** | **1.31 ms** | 164.0 ms | 214.2 ms | 214.2 ms | **3.1 MiB** | **1.5 MiB** |
| **`wasmtime v52.0.1`（Cranelift JIT）** | **4/4** | 9.33 ms | **33.4 ms** | **33.9 ms** | 64.9 ms | 18.5 MiB | 65.6 MiB |
| **`wasmer v7.6.0`（Cranelift JIT）** | 2/2（`W02/03 OOS`） | 32.14 ms | 34.1 ms | 65.1 ms | **64.0 ms** | 75.3 MiB | 217.1 MiB |
| **`wazero v1.12.0`（Go 编译器）** | 3/3（`W03 OOS`） | 7.45 ms | 165.0 ms | 264.2 ms | 214.8 ms | 5.4 MiB | 5.4 MiB |

</details>

---

### 赛道四 · 硬件虚拟化 MicroVM（`crates/nano-kvm`）

严格对标 KVM VMM 同行（`Cloud Hypervisor v55.0`、`QEMU-KVM 8.2.2`、`Firecracker v1.19.0`），在 `/dev/kvm` 与 `128 MiB` 内存下启动**字节完全一致的官方 Linux PVH `vmlinux + initramfs`**。

![赛道四 KVM 硬件 MicroVM 同内核 Linux PVH 对比](docs/assets/zh/eval-kvm.svg)

- **同内核 Linux PVH 冷启**：**108.96 ms** p50（**116.01 ms** p95、**66.3 MiB** RSS），领先同机 Cloud Hypervisor `136.0 ms`、QEMU-KVM `212.4 ms` 与 Firecracker `220.7 ms`；裸机 64 位底噪 **8.95 ms** / **8.3 µs/VMExit** / **2/2** MMIO 与 I/O 端口拦截。
- **CoW 快照热恢复（`v0.0.2`，`Ch K4`）**：`--snapshot-save <DIR>` 捕获就绪态后，`--mode restore --snapshot <DIR>` 通过 `MAP_PRIVATE` 写时复制映射 `mem.bin`，嵌套 `/dev/kvm` 下端到端耗时再降 **2.85×**（`110.99 ms → 38.97 ms` p50），峰值 RSS 骤降 **5.7×**（`68.2 MiB → 12.0 MiB`），二进制仅 **444 KiB**。
- **诚实边界**：`nano-kvm` 为保持教材级可读性刻意省略了 `virtio-blk`/`virtio-net`/`virtio-fs` 与 `jailer`。生产多租户云集群请直接选用 Firecracker 或 Cloud Hypervisor（配合 `jailer` + 快照 `vmgenid` 熵重播种）。

<details>
<summary><b>展开赛道四完整数据表（同内核 Linux PVH · /dev/kvm）</b></summary>

| KVM VMM（`/dev/kvm` Linux） | 客户机负载 | 启动 p50 | 启动 p95 | 峰值 RSS | 二进制体积 |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **`nano-kvm (Snapshot Restore)`** | **CoW `MAP_PRIVATE` 热恢复快照 (128 MiB)** | **38.97 ms** | **46.07 ms** | **12.0 MiB** | **444 KiB** |
| **`nano-kvm (Linux PVH)`** | **同份 `vmlinux + initramfs` (128 MiB)** | **108.96 ms** | **116.01 ms** | 66.3 MiB | **444 KiB** |
| **`Cloud Hypervisor v55.0`** | 同份 `vmlinux + initramfs` (128 MiB) | 136.04 ms | 141.96 ms | 69.9 MiB | 7.4 MiB |
| **`QEMU-KVM 8.2.2`** | 同份 `vmlinux + initramfs` (128 MiB) | 212.37 ms | 217.47 ms | 150.5 MiB | 25.2 MiB |
| **`Firecracker v1.19.0`** | 同份 `vmlinux + initramfs` (128 MiB) | 220.70 ms | 225.16 ms | **58.6 MiB** | 3.8 MiB |
| *`nano-kvm (裸机底噪)`* | *64 位负载（2 MiB · 无内核）* | *8.95 ms* | *10.98 ms* | *2.2 MiB* | *411 KiB* |

</details>

---

## 学习资料与延伸阅读

| 资料 | 适用场景 | 链接 |
| :--- | :--- | :--- |
| **飞书中文手把手教程** | 从零理解原理 → 逐模块手搓组装（对应源码 `Ch 0`–`Ch K3`）→ 课后破防作业 + 12 道面试真题 | [**打开飞书云文档 →**](https://icnuvcafo3b9.feishu.cn/docx/T7dDdzuugoaYKQx1L7pcO7d3n6f) |
| **中文学习手册（Markdown）** | 零基础心智模型、14 个核心术语表、3 天源码组装路线（`Ch 0`–`Ch K3`）与 12 道 Staff 面试题 | [`docs/STUDY_GUIDE_ZH.md`](docs/STUDY_GUIDE_ZH.md) · [`English`](docs/STUDY_GUIDE.md) |
| **4 个 5 分钟破防实验（Markdown）** | 亲手删掉 1 行核心防线，实时见证沙箱逃逸或 600 ms 性能悬崖，一键恢复 | [`docs/LABS_ZH.md`](docs/LABS_ZH.md) · [`English`](docs/LABS.md) |
| **漏洞图谱与原始实测数据** | 2025–2026 真实 CVE 与 32 项探针 `P01–P32` 映射表 + 三端 CI 原始 JSON 数据 | [`catalog/VULNERABILITY_CATALOG.md`](catalog/VULNERABILITY_CATALOG.md) · [`bench/data/`](bench/data/) |
