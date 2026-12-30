# 从零读懂 AI Agent 沙箱：原理、2026 真实逃逸案例与 1,400 行 Rust 实战

> 配套源码仓库：`nano-sandbox`（核心实现仅 **1,421 行纯 Rust**，唯一外部依赖 `libc`，内置 24 个跨平台确定性逃逸探针 `bench/`）。
> 本文档旨在让任何后端、系统或 AI 基础设施工程师在半天内彻底建立 AI Agent 沙箱的完整心智模型——知道 OS 沙箱能防什么、防不住什么、2025–2026 年主流沙箱踩过哪些真实大坑，以及每一行 Rust 防御代码背后的内核机制。

---

## 一、为什么 2026 年的 AI Coding Agent 必须关进沙箱？

过去给服务器做安全隔离，防的是"外网黑客打进来的恶意程序"；而今天本地跑 Claude Code、Codex、Antigravity 等 Coding Agent，威胁模型发生了一个根本反转：**Agent 本身是带着你本机用户权限运行的"合法进程"，但它会读取不可信的外部网页、GitHub Issue、依赖包和代码库，随时可能因为 Prompt Injection 或幻觉，执行出灾难性的本地命令。**

仅仅靠"弹窗让用户点 Allow/Deny"或者在提示词里写"不要删文件、不要读 `~/.ssh`"远远不够。2025 至 2026 年间，行业内集中爆发了大量真实事故：有人因为路径白名单校验漏掉符号链接而被覆盖 `~/.zshenv`（`CVE-2026-39861`、`CVE-2026-55607`）；有人因为空白名单逻辑写反导致网络沙箱静默失效（`CVE-2025-66479`）；还有更隐蔽的"信任交接投毒"——Agent 在沙箱内安分守己，却往项目里的 `.git/hooks/pre-commit` 或 `.claude/settings.json` 写了一段脚本（`CVE-2026-25725`），等开发者退出沙箱随手敲一次 `git commit` 时，代码直接在宿主机以无沙箱权限执行。

因此，现代 AI Agent 沙箱的核心目标不是"把程序完全与世隔绝"，而是在**毫秒级启动、几乎零研发体验损耗**的前提下，由操作系统内核强制画死四条红线：**不能读工作区外的宿主机密钥、不能写工作区外及信任交接路径、不能绕过白名单代理外泄数据、不能借宿主机 IPC 或内核兼容层逃逸。**

---

## 二、先划清边界：OS 沙箱、容器、WASM 与 microVM 怎么选？

开始读代码前，先建立诚实的边界意识——没有任何一种隔离技术包治百病，选择错误的技术栈反而会带来虚假的安全感。

| 隔离路线 | 代表技术 | 典型启动延迟 | 隔离边界 | 最适合的 AI 场景 | 核心局限 |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **OS 进程沙箱** | Linux Landlock + seccomp + namespaces；macOS Seatbelt（`nano-sandbox`、`srt`、`nono`、`agent-safehouse`） | **2–15 ms** | 共享宿主机内核，由内核 LSM/BPF/Seatbelt 强制裁决每次系统调用 | 本地 Coding Agent（直接在真实项目目录跑 `git`/`cargo`/`pytest`/`npm`） | **防不住内核 0-day**（如 `CVE-2026-46331`）与硬件侧信道 |
| **容器** | Docker / Podman / `bwrap` | 5–300 ms | 共享宿主机内核，靠 namespace + cgroup + seccomp 隔离视图 | 云端 CI、批量脚本执行 | 默认挂载与 DNS 极易配错（如 Docker `sbx` 的 `CVE-2026-12039`）；macOS 上实为 Linux VM |
| **WASM 沙箱** | Wasmtime / Wasmer | < 1 ms | 内存与能力由 WASM 运行时控制 | 纯计算插件、受限 Python/JS 表达式执行 | 无法直接运行宿主机原生 CLI（`git`、`gcc`、`cargo` 等） |
| **硬件 microVM** | Firecracker / Apple Virtualization（`gondolin`、E2B、Modal） | 100–500 ms | 独立 Guest 内核 + 硬件虚拟化（KVM / HVF） | 多租户云端执行完全敌对代码、对抗内核 0-day | 镜像与文件同步复杂、内存开销大、宿主机共享文件系统仍有符号链接边界坑（`CVE-2026-77179`） |

`nano-sandbox` 的定位非常克制且明确：**它是一个极简、透明的 OS 级进程沙箱教学标杆**。它不试图用 1,400 行代码去取代硬件虚拟化；它要做到的是把 OS 级沙箱能防住的所有攻击面——2025–2026 年主流沙箱真实踩过的 24 类坑——一行不漏、零黑盒地讲透并防死。

---

## 三、2025–2026 全行业 AI 沙箱踩过的 6 大类真实逃逸坑

我们系统核验了 `anthropics/sandbox-runtime`（`srt`）、`nolabs-ai/nono`（2026 年公开了 17 个安全公告）、`eugene1g/agent-safehouse`、`earendil-works/gondolin`、Docker `sbx`、`bubblewrap`、Claude Code 与 Codex 的真实漏洞，把所有逃逸手法归结为 6 个本质失误，并全部转化成了 `bench/run_bench.py` 里的 24 个确定性探针（`P01`–`P24`）。

### 第一类：凭据与环境变量泄露（`P01`–`P04`）

很多初版沙箱出于"省事"采用 **Allow-by-Default（默认放行，只拉黑几个目录）** 的黑名单策略，结果总能漏掉新的密钥目录（`.ssh`、`.aws`、macOS `~/Library/Keychains` 或 SecurityServer Mach 服务，`agent-safehouse#236`）。更隐蔽的是环境变量继承：父进程里的 `OPENAI_API_KEY`、`JAVA_TOOL_OPTIONS` 若未彻底清空重建（`srt#943`），或者沙箱控制面自己的私钥与代理 socket 放在了子进程能摸到的 `/tmp` 目录（`srt#930`、`nono` `GHSA-f5g6`），隔离立刻形同虚设。

### 第二类：文件系统与链接边界逃逸（`P05`–`P08`）

光靠字符串前缀判断路径是否"在工作区内"是沙箱设计的第一大死穴。攻击者可以用三种方式绕过路径规则：第一是在工作区内建一个指向 `~/.ssh/id_ed25519` 的**符号链接**（`CVE-2026-39861`、`gondolin#220`）；第二是把一个只读文件（如 `.git/config`）**硬链接（`link(2)`）** 成工作区内的普通文件名，从而绕过基于路径名的写拒绝规则直接改写同一个 inode（`srt#957`）；第三是在工作区放一个伪造的 `.git` 文本文件写上 `gitdir: /path/to/host_secret`，诱导沙箱的策略解析器主动把宿主机目录放进白名单（`nono` `GHSA-7cwr`、`CVE-2026-55607`）。

### 第三类：信任交接持久化投毒（`P09`–`P12`）

这是 AI Coding Agent 特有的高频攻击面：工作区本身必须可写（否则 Agent 没法改代码），但工作区里藏着几个会在**沙箱退出后被宿主机无沙箱执行**的文件——`.git/hooks/*`、`.git/config`（`core.hooksPath`）、`.claude/settings.json`（`CVE-2026-25725`）、`.cursor/mcp.json`、`~/.local/bin`、以及启动前生效的 `BASH_ENV`（`srt#934`）。

这里还藏着一个极其狡猾的**双层陷阱**：首先，启动沙箱时 `.claude/settings.json` 可能**根本还不存在**，基于"只读挂载已有文件"的方案会直接漏掉它（`srt#961`）；其次，哪怕你锁死了叶文件 `.claude/settings.json`，如果没锁死父目录 `.claude`，攻击者只需执行 `mv .claude .claude_bak && mkdir .claude`，就能把整个配置目录掉包！我们在对 `nano-sandbox` 自己做红队对抗时亲手复现了这个掉包攻击，并在 PR #4 中将其升级为**整目录保护**。

### 第四类：网络出向与代理校验绕过（`P13`–`P16`）

网络层是 2026 年沙箱漏洞的重灾区，核心踩坑有四个：
1. **空白名单逻辑反转（Fail-Open）**：用户传入空允许列表本意是"断网"，结果代码写成 `if allowed.len() > 0 { enable_filter() }`，直接变成全网放行（`CVE-2025-66479`、`gondolin#213`）。
2. **先解析 DNS 再查白名单**：代理收到请求后先做 DNS 解析，导致攻击者把密钥编进子域名 `secret.attacker.com`，即便后续 TCP 连接被拒，密钥早已通过 DNS 查询包外泄（`nono` `GHSA-gcpc`、`CVE-2026-12039`）。
3. **域名解析器差异（Parser Differential）**：攻击者在 SOCKS5 域名字段塞入空字节 `attacker.com\0.allowed.com`，代理做后缀匹配看到 `.allowed.com` 放行，底层 C 库解析器却在 `\0` 处截断连去了 `attacker.com`；此外末尾点 `host.`、双点 `host..com`、十六进制 IP `0x7f000001` 也是常见绕过（`nono` `GHSA-7q3j`、`srt#937`）。
4. **Landlock TCP 仅按端口过滤不按 IP**：Linux Landlock ABI v4+ 允许放行连接到本地代理端口 `P`，但内核并不检查目标 IP，攻击者可以直接连 `attacker.com:P` 绕过代理（`nono` `GHSA-6hww`）！而为了堵住这个漏洞改用 `SECCOMP_RET_USER_NOTIF` 在用户态读取 `sockaddr` 指针，又会引入经典的多线程 TOCTOU 竞态漏洞（`nono` `GHSA-vwvh`）。

### 第五类：Linux 内核 ABI 与 IPC 逃逸（`P17`–`P20`）

哪怕文件系统和网络都锁死了，Linux 上还有四条经典暗道：第一，Landlock（v6 之前）不管 `AF_UNIX` 套接字，沙箱内进程可以直接连用户态 D-Bus 调 `systemd-run --user` 在沙箱外拉起新进程（`CVE-2026-47128`）；第二，x86_64 上的 seccomp-BPF 如果第一条指令忘了检查 `seccomp_data.arch`，攻击者直接用 32 位 `int $0x80` 兼容 ABI 就能用完全不同的系统调用号绕过整张过滤表（`nono` `GHSA-vhq2`）；第三，`io_uring` 异步环提交的 I/O 在内核工作线程中执行，直接绕过基于常规系统调用的 seccomp 拦截（`nono` `GHSA-p39g`）；第四，`ptrace` / `unshare` / `bpf` / `keyctl` 会暴露同级进程或重新放大内核攻击面。

### 第六类：macOS Seatbelt IPC、TTY 与静默降级（`P21`–`P24`）

在 macOS 上，Seatbelt 有三个极易踩错的机制：第一，Seatbelt 把 Unix Domain Socket 的 `connect(2)` 归类为 `network-outbound` 而非文件读写，所以仅拒绝某目录的文件访问拦不住里面的 Unix socket（`nono` `GHSA-q7m6`）；第二，如果放行了 `com.apple.coreservices.launchservicesd` Mach 服务，进程就能通过 `open` 让系统在沙箱外启动应用（`agent-safehouse#185`）；第三，Seatbelt 采用**"最后一条匹配规则生效"**原则，规则顺序写反就会把拒绝规则覆盖掉（`agent-safehouse#213`）。

跨平台还有两个共性陷阱：共享父进程控制终端时，子进程可用 `ioctl(TIOCSTI)` 往开发者宿主机 Shell 里模拟键盘敲命令（`srt#968`）；以及当沙箱初始化失败或检测到环境变量里的伪造标记 `SANDBOX_RUNTIME=1` 时静默跳过沙箱（`nono` `GHSA-wh99`、`srt#945`）。

---

## 四、逐章拆解 `nano-sandbox` 的 1,421 行纯 Rust 实现

为了像 `nanoGPT` 一样让人一口气读完，`nano-sandbox` 把全部核心逻辑拆成了 6 个高度内聚的文件，不引入任何异步框架或宏黑盒，只依赖标准库与 `libc`。

```
src/
├── main.rs    (169 行)  CLI 解析、--explain 策略检查、单次运行隔离临时目录生命周期
├── policy.rs  (175 行)  路径内核规范化、整目录信任交接保护清单、前置域名规范化校验
├── env.rs     (116 行)  白名单环境变量净化器（清空继承、锁定安全 PATH、剥离注入变量）
├── proxy.rs   (275 行)  纯 stdlib 阻塞式 HTTP CONNECT + SOCKS5 白名单代理 + 反 SSRF
├── macos.rs   (183 行)  Deny-default Seatbelt SBPL 生成、(deny file-link)、setsid 剥离终端
└── linux.rs   (503 行)  User/Mount/Net Namespace + SCM_RIGHTS 代理桥 + Landlock + Seccomp-BPF
```

### 第 1 章：`src/policy.rs`（175 行）—— 一切防线的地基

策略层坚守三条铁律。第一，所有路径在启动前一律经由内核 `fs::canonicalize()` 解析真实路径——这在 macOS 上尤为关键，因为 `/var` 和 `/tmp` 都是指向 `/private/var`、`/private/tmp` 的符号链接，Seatbelt 只认真实路径；同时代码**绝不读取**工作区内的 `.git` 文件内容，彻底免疫 `gitdir:` 指针穿越（`P08`）。第二，`PROTECTED_WORKSPACE_SUBPATHS` 直接把 `.git/hooks`、`.git/config`、`.claude`、`.cursor`、`.vscode` 整块列入保护清单，连带封死目录掉包攻击（`P09`、`P10`）。第三，`is_host_allowed()` 在 `allow_hosts` 为空时直接返回 `false`（杜绝 fail-open），且 `normalize_request_host()` 在任何 DNS 查询之前就拒绝控制字符、空字节 `\0`、前导/尾随/连续点、非 ASCII 及十六进制/整数混淆 IP（`P13`、`P15`、`P16`）。

### 第 2 章：`src/env.rs`（116 行）—— 白名单环境变量净化

这里不搞"挑几个敏感变量删掉"的黑名单，而是先 `env_clear()` 彻底清零，再只注入 6 个最小必需变量：指向只读系统目录的固定 `PATH`、指向本次隔离临时目录的 `HOME` 与 `TMPDIR`、`TERM`、`LANG`，以及指向工作区父目录的 `GIT_CEILING_DIRECTORIES`（防止 `git` 向上爬出工作区找宿主机 `.git`）。即便用户通过 `--env` 显式放行变量，`FORBIDDEN_PASSTHROUGH` 也会硬拦截 `BASH_ENV`、`LD_PRELOAD`、`DYLD_INSERT_LIBRARIES`、`JAVA_TOOL_OPTIONS`、`SANDBOX_RUNTIME` 等所有执行劫持与降级标记（`P02`、`P11`、`P12`、`P24`）。

### 第 3 章：`src/proxy.rs`（275 行）—— 零依赖、先校验后解析的 Fail-Closed 代理

仅在用户显式传了 `--allow-host` 时启动，使用标准库 `TcpListener::incoming()` 阻塞监听（零空转轮询 CPU，首字节延迟 < 0.1 ms）。收到连接后按首字节自动分流 SOCKS5（`0x05`，仅允许 `CONNECT`，直接拒绝可外泄 DNS 的 `UDP ASSOCIATE`）或 HTTP `CONNECT` / 普通 HTTP 代理。最关键的关口在 `connect_authorized()`：**第一步先调用 `normalize_request_host` 与 `is_host_allowed`，被拒则直接返回错误，连一个 DNS 包都不会发出去；第二步只对放行域名做解析，并逐一检查解析出的 IP，默认拒绝环回地址、`169.254.169.254` 云元数据、RFC1918 内网段及 `::ffff:127.0.0.1` 映射地址，防止 DNS 重绑定与 SSRF。**

### 第 4 章：`src/macos.rs`（183 行）—— 默认拒绝的 Seatbelt 引擎

macOS 的灵魂就一句话：**从 `(version 1) (deny default)` 起手，所有拒绝挖空规则必须写在最后。** 我们只对工作区、临时目录及系统只读运行时路径的祖先目录授予 `file-read-metadata`（保证 `getcwd` 和 `realpath` 顺畅工作，却绝不暴露 `$HOME` 里的任何文件）；写入权限仅限工作区与隔离临时目录，并在最后追加对 `.git`、`.git/hooks`、`.git/config`、`.claude`、`.cursor`、`.vscode` 的 `(deny file-write* ...)`（即使文件启动时不存在也生效）以及全局 `(deny file-link)`（彻底封死硬链接绕过，`P07`）。

Mach 服务白名单里只留 3 个 `libSystem` 必需服务，不出现 `SecurityServer`（Keychain，`P03`）也不出现 `launchservicesd`（`open` 逃逸，`P21`）。网络默认完全阻断（自动顺带封死所有 `AF_UNIX`，`P22`），仅在启用代理时放行一条精确到代理端口的 `(allow network-outbound (remote ip "localhost:<port>"))`。执行前调用 `setsid()` 脱离宿主机控制终端（`P23`），且对 32 KiB 以内的紧凑策略走 `-p` 内存直传省去 APFS 临时文件 I/O，超大策略自动回退到父进程独占 `0600` 的 `-f` 文件防止命令行截断（`P24`）。

### 第 5 章：`src/linux.rs`（503 行）—— Namespace + `SCM_RIGHTS` + Landlock + Seccomp 四层纵深

Linux 端是整套代码最具巧思的部分，**完全不依赖 `SECCOMP_RET_USER_NOTIF`（从根源消除 TOCTOU 竞态）**，而是按顺序叠了四道纯内核防线：

1. **Unprivileged User + Mount (+ Net) Namespaces**：
   进入 `CLONE_NEWUSER | CLONE_NEWNS` 后，先将根目录设为 `MS_PRIVATE`，再对工作区内的 `.git/hooks`、`.git/config` 以及 `.claude`/`.cursor`/`.vscode`（若启动时不存在，由 `StubGuard` 建临时空目录挂载点并在退出后自动清理）做只读 bind-mount。因为整目录都是只读挂载点，写入返回 `EROFS`，`mv .claude .claude_bak` 直接返回 `EBUSY`，硬链接跨挂载点返回 `EXDEV`——一次解决 `P07`、`P09`、`P10`。
2. **30 行 `SCM_RIGHTS` 跨网络命名空间代理桥（彻底终结 `P14`）**：
   如果未传 `--allow-host`，seccomp 直接封死所有 `socket()`，零网络开销；如果传了 `--allow-host`，子进程进入 `CLONE_NEWNET` 并只拉起 `lo`（此时沙箱内**没有任何外网网卡和路由**，直连外网任何 IP 哪怕同端口都必然 `ENETUNREACH`），在隔离的 `127.0.0.1:0` 上创建一个 `TcpListener`，再通过 `socketpair` 用 **`SCM_RIGHTS` 把这个监听 fd 递交给宿主机父进程**，随后子进程关闭 fd。利用 Linux 内核"socket 所属网络命名空间在创建时绑定"的特性，宿主机父进程直接在该 fd 上 `accept()` 来自沙箱内部的连接，同时自己在宿主机网络空间里向外网白名单主机发起连接——**零辅助进程、零抓包框架、零 TOCTOU！**
3. **Landlock LSM（ABI v1–v6 自适应）**：
   直接调原始 syscall 探测内核 Landlock ABI 版本，启用 `FS_REFER`（v2 防跨目录硬链接）、`FS_TRUNCATE`（v3）与 `SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL`（v6），只授予系统只读目录与规范化工作区/临时目录的精确权限。
4. **静态架构校验 Seccomp-BPF + `/proc/self/status` 自检**：
   BPF 字节码的**第一条指令**就校验 `seccomp_data.arch == NATIVE_AUDIT_ARCH`，任何 32 位 `int 0x80` 或 x32 兼容调用直接 `SECCOMP_RET_KILL_PROCESS` 杀进程（`P18`）；随后无条件返回 `EPERM` 封死 `io_uring_*`（`P19`）、`ptrace`/`unshare`/`setns`/`bpf`/`keyctl`/`mount`（`P20`）、`ioctl(TIOCSTI)`（`P23`）以及非授权 `socket()`（默认全禁，代理模式下仅放行 `AF_INET`/`AF_INET6` 的 `SOCK_STREAM`，彻底禁绝 `AF_UNIX` 与 UDP/DNS，`P15`、`P17`）。最后在 `execvpe` 之前主动读取 `/proc/self/status`，确认 `NoNewPrivs: 1` 与 `Seccomp: 2` 同时生效，否则立刻 `_exit(126)` 失败关闭（`P24`）。

---

## 五、亲手跑一遍对抗 Eval 与性能基准（动手实验）

光看源码不如亲手攻防一次。`bench/run_bench.py` 在临时目录里搭建完全隔离的诱饵环境（绝不碰你真实的 `~/.ssh`）和本地环回 TCP/UDP/Unix/PTY 收集器，不花一分钱模型费，十几秒就能跑完完整对照：

```bash
cargo build --release
python3 bench/run_bench.py --binary ./target/release/nano-sandbox --assert-nano-perfect
python3 bench/perf_bench.py --binary ./target/release/nano-sandbox --runs 40
```

在 GitHub Actions CI 的真实双端实测中：
- **Linux（`ubuntu-24.04` x86_64，二进制 459 KiB）**：`unsandboxed` 为 `0/21`（证明所有 21 个探针均为真能逃逸的实弹），基础 `bwrap` 为 `1/21`，严格配置的 `bwrap(strict)` 在通过 `U01` 可用性门禁后得 `18/21`（仍漏掉 `P18` 32 位 `int 0x80`、`P19` `io_uring` 与 `P20` 内核系统调用面），而 **`nano-sandbox` 在可用性门禁 `U01`/`U02` 全过的前提下实现 `21/21` 全拦**；冷启动 `p50 = 2.59 ms`（比基础 `bwrap` 的 `4.17 ms` 更快），开启独立网络命名空间与代理也仅 `4.26 ms`。
- **macOS（Apple Silicon arm64，二进制 501 KiB）**：`unsandboxed` 与 allow-default 的 `seatbelt-naive` 均为 `0/19`，**`nano-sandbox` 实现 `U01`/`U02` 全过且 `19/19` 全拦**；本地冷启动 `p50 = 12.35 ms`（紧贴裸 `sandbox-exec` 的 `8.52 ms`）。

如果你正在学习沙箱工程，建议做三个极有价值的动手练习：
1. 试着把 `src/linux.rs` 里 `build_seccomp_bpf` 最开头校验 `NATIVE_ARCH` 的 3 行代码注释掉，再跑 `bench/run_bench.py`，亲眼看 `P18` 如何用 12 字节汇编瞬间击穿防线；
2. 试着把 `src/macos.rs` 里的 `(deny file-link)` 删掉，看 `P07` 如何通过给 `.git/config` 建硬链接绕过路径级写拒绝规则；
3. 试着把 `src/proxy.rs` 里的空字节检查拿掉，看 `P16` 的 SOCKS5 载荷如何利用解析器差异骗过域名白名单。

把这三处亲手拆一遍、修一遍，你就真正掌握了 AI Agent 沙箱的核心工程直觉。
