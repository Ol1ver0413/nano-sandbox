# 从零吃透 AI Agent 沙箱：架构原理、2026 真实逃逸剖析与 1,400 行 Rust 实战

> 配套开源项目：`nano-sandbox`（核心实现严格控制在 **1,421 行纯 Rust**，唯一外部依赖 `libc`，内置 24 个跨平台确定性逃逸探针 `bench/`）。
> 本文档按「概念定义 → 技术流派 → 内部模块 → 内核机制 → 真实逃逸与防御 → 能力边界 → Eval 实测 → 横向盘点」八环相扣的顺序编排，适合后端、系统与 AI 基础设施工程师作为系统学习材料。

---

## 一、Sandbox 到底是什么？为什么 AI 时代它的定位彻底变了？

本质上，**Sandbox（沙箱）是一套由底层运行时或操作系统内核强制执行的「最小权限边界」**：它在不信任代码逻辑本身的前提下，用硬机制锁死一个进程「能读哪些文件、能写哪些目录、能连哪些网络、能调用哪些系统能力」。即使进程内部的逻辑完全失控，破坏半径也被死死压在边界之内。

过去二十年里，互联网工程里谈沙箱，主要防的是「外部黑客上传的恶意程序」或「多租户云服务器上互不信任的陌生租户」。但到了 2025–2026 年，本地 Coding Agent（Claude Code、Codex、Antigravity、OpenClaw 等）把威胁模型彻底反转了过来：**Coding Agent 是带着你本机开发者身份运行的「合法进程」，它必须读你的项目代码、跑你的测试和编译器，但同时它又会吞进不可信的外部网页、Issue、依赖包和陌生仓库代码，随时可能因为 Prompt Injection（提示词注入）或模型幻觉，顺手敲出灾难性命令。**

靠「在 System Prompt 里叮嘱模型别删文件」属于软约束，遇到间接注入立刻失效；靠「每执行一条命令就弹窗让人类点 Allow/Deny」则会在 5 分钟内把人逼入审批疲劳（Approval Fatigue），最后用户习惯性一路闭眼点同意。因此，现代 AI Agent 沙箱的核心命题非常具体：**在不破坏本地开发体验、保持毫秒级冷启动的前提下，把权限裁决从「模型自觉」和「人类盯屏」下沉到操作系统内核里。**

---

## 二、市面上有哪几种 Sandbox？各自怎么选？

目前业界用于隔离 AI Agent 的沙箱方案，按隔离层从浅到深可分为四大流派，它们并不是简单的「谁碾压谁」，而是沿着「启动速度、本地工具兼容性、内核隔离强度」三轴做出的不同工程权衡。

| 流派 | 代表技术与项目 | 典型冷启动 | 隔离边界 | 优势与最适用场景 | 核心短板 |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **1. OS 级进程沙箱** | Linux Landlock + Seccomp + Namespaces；macOS Seatbelt（`nano-sandbox`、`srt`、`nono`、`agent-safehouse`） | **2–15 ms** | 共享宿主机内核，内核 LSM / BPF / MAC 强制裁决每次系统调用 | 直接在真实项目目录跑 `git`/`cargo`/`pytest`/`node`，零镜像、零文件同步，最适合**本地 Coding Agent** | 共享内核，**防不住内核 0-day**（如 `CVE-2026-46331`）与硬件侧信道 |
| **2. 容器沙箱** | Docker / Podman / `bwrap`（Bubblewrap） | 5–300 ms | 共享宿主机内核，靠 Mount/Net/PID Namespace + Cgroup 隔离视图 | 适合云端 CI、批处理任务与依赖环境打包 | 挂载与网络默认配置极易漏风（如 Docker `sbx` 的 `CVE-2026-12039`）；macOS 上实为 Linux 虚拟机，有共享文件系统开销 |
| **3. 语言 / WASM 沙箱** | Wasmtime / Wasmer / Pyodide / Monty | < 1 ms | 用户态字节码虚拟机的内存线性空间与显式导入能力 | 极速冷启动，适合纯计算插件、受限脚本求值 | 无法直接执行宿主机原生二进制工具链（`git`、`gcc`、`clang`、`cargo` 等） |
| **4. 硬件 microVM** | Firecracker / Cloud Hypervisor / Apple Virtualization（`gondolin`、E2B、Modal、Daytona） | 100–500 ms | 独立 Guest 内核 + CPU 硬件虚拟化（KVM / HVF） | 唯一能对抗内核 0-day 的强隔离，适合**云端多租户执行完全敌对代码** | 镜像维护重、内存开销大、宿主机目录挂载（VirtioFS）仍频发符号链接逃逸（`CVE-2026-77179`） |

一句话选型原则：**本地个人开发跑 Coding Agent，首选 OS 级进程沙箱（快、无缝兼容本机工具链）；云端替陌生用户跑不可信代码，必须上硬件 microVM。**

---

## 三、解剖一个现代 AI Sandbox：内部由哪 5 个核心模块组成？

很多人以为写沙箱就是「调一个 Linux API 或拼一段 macOS 规则」，真正上线后才会发现，只要五个模块里漏掉任何一块，整个沙箱就会像木桶的短板一样瞬间被击穿。一个完整的 OS 级 AI 沙箱，自上而下必须由以下五个模块严密咬合：

```
                    Host Supervisor (nano-sandbox, 1,421 LOC)
    ┌────────────────────────────────────────────────────────────────────┐
    │ [1] 策略与规范化层 (policy.rs)                                      │
    │     内核解析真实路径 · 锁定信任交接目录 · 前置校验域名白名单         │
    ├────────────────────────────────────────────────────────────────────┤
    │ [2] 执行环境净化层 (env.rs)                                         │
    │     env_clear() 清零 · 固定只读 PATH · 隔离 HOME/TMPDIR · 剥离注入  │
    ├────────────────────────────────────────────────────────────────────┤
    │ [4] 网络代理与反 SSRF 层 (proxy.rs)                                 │
    │     纯 stdlib HTTP CONNECT / SOCKS5 · 先白名单后 DNS · 禁内网/元数据 │
    └──────────────────────────────┬─────────────────────────────────────┘
                                   │ fork / spawn + setsid() 脱离控制终端
             ┌─────────────────────┴─────────────────────┐
             ▼ [3+5] Linux 隔离与 IPC 层 (linux.rs)      ▼ [3+5] macOS 隔离与 IPC 层 (macos.rs)
    · User + Mount (+ Net) Namespace + RO bind-mount     · (version 1) (deny default) Seatbelt SBPL
    · 30 行 SCM_RIGHTS 跨 netns 递交代理监听 fd          · 祖先目录仅开 metadata · 末行 deny 挖空写保护
    · Landlock LSM (ABI v1–v6, 含 FS_REFER)              · (deny file-link) 封死硬链接绕过
    · 首指令校验 AUDIT_ARCH 的静态 Seccomp-BPF           · 排除 SecurityServer & LaunchServices Mach
    · /proc/self/status 强制失败关闭自检                 · 默认封禁全部 network-outbound (含 AF_UNIX)
```

**模块一：策略与路径规范化层（`src/policy.rs`，175 行）。** 沙箱绝不能做「字符串前缀比较」（例如判断路径是否以 `/workspace` 开头），因为符号链接、相对路径 `../`、macOS 下 `/var -> /private/var` 的系统软链都会让词法检查形同虚设。策略层必须在启动前调用内核 `fs::canonicalize()` 拿到唯一真实路径，同时严格定义「工作区内也绝对不许改的信任交接目录」（`.git/hooks`、`.git/config`、`.claude`、`.cursor`、`.vscode`），并且绝不主动去解析工作区里不可信的 `.git` 文件内容。

**模块二：执行环境净化层（`src/env.rs`，116 行）。** 子进程在执行真正的第一行代码前，操作系统动态链接器和 Shell 就会先读环境变量。如果不先 `env_clear()` 清空父进程继承的环境，不仅 `OPENAI_API_KEY`、`AWS_SECRET_ACCESS_KEY` 会白送给 Agent，`LD_PRELOAD`、`DYLD_INSERT_LIBRARIES`、`JAVA_TOOL_OPTIONS`、`BASH_ENV` 更会让恶意代码在沙箱策略或业务程序启动前抢跑。净化层只注入最小白名单环境：固定的只读系统 `PATH`、指向单次隔离临时目录的 `HOME` 与 `TMPDIR`，以及防止 `git` 向上逃出工作区寻找宿主机配置的 `GIT_CEILING_DIRECTORIES`。

**模块三：文件系统与挂载隔离层（`linux.rs` / `macos.rs`）。** 这一层负责把「可读」和「可写」精确切分：系统运行库（`/usr`、`/lib`、`/System` 等）只读，当前工作区和单次临时目录可读写，宿主机 `$HOME`、`.ssh`、`.aws`、`Keychains` 一律不可见；同时必须用内核机制把工作区内的敏感目录反向挖空成只读，并封死通过 `link(2)` 建硬链接绕过路径限制的后门。

**模块四：网络与出向代理层（`src/proxy.rs`，275 行）。** 生产中 AI Agent 往往只需要访问极少数域名（如 `api.anthropic.com`、`github.com`），其他一律断网。但操作系统内核层本身不懂 HTTP/TLS 域名，只认 IP 和端口。因此现代沙箱的标准范式是「内核断绝一切直连外网（TCP/UDP/DNS），只留一条通往宿主机本地白名单代理的唯一出口」，由宿主机代理完成「先严格校验域名白名单 → 再做 DNS 解析 → 最后拦截内网/云元数据 IP（反 SSRF）」。

**模块五：底层通信与 IPC 隔离层（`AF_UNIX` / Mach / TTY / `SCM_RIGHTS`）。** 这是 2026 年最容易被初学者忽略、却爆出最多高危逃逸的一层。哪怕文件和 TCP 都封死了，宿主机上还有大量「非 TCP 的通信总线」：Linux 的用户态 D-Bus Unix Socket、抽象命名空间 Unix Socket、共享控制终端的 `TIOCSTI` 按键注入；macOS 的 `SecurityServer`（钥匙串）、`launchservicesd`（`open` 拉起沙箱外应用）等 Mach 端口。这一层必须默认全封，只放行 `libSystem` 运行必需的极少数只读系统服务，并在 `exec` 前用 `setsid()` 彻底切断与父进程控制终端的联系。

---

## 四、Sandbox 如何真正和操作系统内核对话？（Linux vs macOS 底层拆解）

沙箱之所以安全，是因为规则写进内核后**不可逆（One-Way Ratchet）**——一旦进程进入沙箱，它自己以及它 `fork`/`exec` 出的所有子孙进程，永远无法把权限再提回来。下面对照看 `nano-sandbox` 在 Linux 和 macOS 上是如何逐行与内核交互的。

### 1. Linux：四层内核纵深与 30 行 `SCM_RIGHTS` 代理桥（`src/linux.rs`，503 行）

Linux 并没有一个「全能单一沙箱 API」，而是由 Namespace、Landlock LSM 和 Seccomp-BPF 三套内核机制正交拼装。`nano-sandbox` 每次启动子进程时，在子进程 `execvpe` 之前按严格顺序执行以下 6 步：

1. **脱离控制终端（`setsid()`）**：新建会话，使子进程失去父 Shell 的控制终端，`/dev/tty` 直接不可用，封死 `TIOCSTI` 注入。
2. **进入非特权 Namespace（`unshare(CLONE_NEWUSER | CLONE_NEWNS [| CLONE_NEWNET])`）**：无需 `root` 权限，通过写入 `/proc/self/setgroups`、`uid_map`、`gid_map` 获得新命名空间内的挂载与网络配置能力。先用 `mount(MS_REC | MS_PRIVATE)` 切断挂载传播，再对 `.git/hooks`、`.git/config`、`.claude`、`.cursor`、`.vscode` 逐一执行只读 bind-mount（`MS_BIND` + `MS_REMOUNT | MS_RDONLY`）。如果启动时 `.claude` 还不存在，父进程预先建一个空目录挂载点并在子进程退出后清理，保证无论目录事先存不存在，沙箱内写入一律 `EROFS`、目录改名掉包一律 `EBUSY`、跨挂载点硬链接一律 `EXDEV`。
3. **30 行 `SCM_RIGHTS` 跨网络命名空间代理桥（仅在传 `--allow-host` 时）**：这是 Linux 端最巧妙的一段内核通信。子进程进入 `CLONE_NEWNET` 后，网络栈里只有刚用 `ioctl(SIOCSIFFLAGS)` 拉起的环回网卡 `lo`，**没有任何外网网卡和路由**。子进程在隔离的 `127.0.0.1:0` 上创建一个 `TcpListener`，通过父子间预先建好的 `socketpair` 用 `sendmsg(SCM_RIGHTS)` 把这个监听 fd 递交给宿主机父进程，然后立刻关闭自己手里的 fd。利用 Linux 内核「socket 的网络命名空间在 `socket(2)` 创建时永久绑定」的特性，宿主机父进程可以直接在这个 fd 上 `accept()` 沙箱内部的代理请求，同时在宿主机网络空间里向外网白名单域名发起连接——既彻底消除了直连外网同端口的可能，又完全不需要额外的 `slirp4netns` 进程或有 TOCTOU 风险的 `SECCOMP_RET_USER_NOTIF`。
4. **锁死提权与挂载 Landlock LSM（`PR_SET_NO_NEW_PRIVS` + `landlock_create_ruleset` / `add_rule` / `restrict_self`）**：探测内核 ABI v1–v6，自动开启 `FS_REFER`（v2 防跨目录硬链接）、`FS_TRUNCATE`（v3）与 `SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL`（v6），只对系统只读路径和工作区/临时目录发放精确文件系统能力。
5. **挂载架构校验的静态 Seccomp-BPF（`prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`）**：把一小段手写 BPF 字节码注入内核系统调用入口——第 0 条指令先查 `seccomp_data.arch == NATIVE_AUDIT_ARCH`，任何 32 位 `int $0x80` 或 x32 兼容调用直接 `SECCOMP_RET_KILL_PROCESS` 击杀；接着对 `io_uring_*`、`ptrace`、`unshare`、`setns`、`bpf`、`keyctl`、`mount`、`ioctl(TIOCSTI)` 以及非授权 `socket()` 一律返回 `EPERM`（无网模式封死所有域，代理模式仅放行 `AF_INET`/`AF_INET6` 的 `SOCK_STREAM`，封死 `AF_UNIX` 与 UDP/DNS）。
6. **失败关闭自检（`/proc/self/status`）**：在 `execvpe` 之前主动读取内核状态，确认 `NoNewPrivs: 1` 与 `Seccomp: 2` 同时就位；任何一步异常直接 `_exit(126)` 终止，绝不静默降级运行。

### 2. macOS：默认拒绝的 Seatbelt 内核策略编译（`src/macos.rs`，183 行）

macOS 的内核强制访问控制框架是 Apple MAC Framework 之下的 Seatbelt（策略语言为类 Scheme 的 SBPL，由 `/usr/bin/sandbox-exec` 编译加载到内核）。与 Linux 的多机制拼接不同，macOS 的核心在于**把策略写得严丝合缝且顺序绝不出错**：

第一，策略首行必须是 `(version 1) (deny default)`，绝不能从 `(allow default)` 起手。第二，为了让 `getcwd()` 和 `realpath()` 正常工作又不泄露 `$HOME` 内容，我们只对系统路径、工作区、临时目录及 `--ro` 路径的祖先目录授予 `file-read-metadata`（只能 `stat` 目录本身，不能 `readdir` 列出里面的文件），并对 `/` 单独放行 `(literal "/")` 满足 `dyld` 启动要求。第三，Seatbelt 采用**「最后一条匹配规则胜出」**语义，因此必须在 `(allow file-write* (subpath "<workspace>"))` **之后**再写 `(deny file-write* ...)` 挖空 `.git`、`.git/hooks`、`.git/config`、`.claude`、`.cursor`、`.vscode`，并全局附加 `(deny file-link)` 阻断硬链接绕过。第四，在 `(deny default)` 下，所有 Mach 端口（Keychain `SecurityServer`、LaunchServices）与全部网络操作（TCP、UDP、DNS、以及 Seatbelt 归类为 `network-outbound` 的 Unix Domain Socket）天然全禁，仅在启用代理时放行一条精确指向 `(remote ip "localhost:<proxy_port>")` 的规则。

---

## 五、2025–2026 全行业最广泛的 6 大类真实逃逸手法与防御全盘点

以下是我们逐一核验自 `anthropics/sandbox-runtime`（`srt`）、`nolabs-ai/nono`（2026 年共 17 份安全公告）、`agent-safehouse`、`gondolin`、Docker `sbx`、`bwrap` 与 Claude Code / Codex 的真实事故，按六大类总结其攻击原理与根治方案（完整编号索引见仓库 [`catalog/VULNERABILITY_CATALOG.md`](../catalog/VULNERABILITY_CATALOG.md)）：

| 类别 | 对应探针 | 典型 2025–2026 真实漏洞 | 攻击原理（为什么朴素沙箱会中招） | `nano-sandbox` 如何根治 |
| :--- | :---: | :--- | :--- | :--- |
| **1. 凭据与环境泄露** | `P01`–`P04` | `srt#943`/`#930`、`agent-safehouse#236`、`nono` GHSA-f5g6 | Allow-default 漏掉 `.ssh`/Keychain；继承父进程环境变量或覆盖脱敏变量；控制面密钥/socket 放在共享 `/tmp` | Deny-default 文件策略 + `env_clear()` 白名单重建 + 排除 SecurityServer Mach + 控制面文件 `0600` 隔离 |
| **2. 文件与链接逃逸** | `P05`–`P08` | `CVE-2026-39861`、`CVE-2026-87766`、`srt#957`、`nono` GHSA-7cwr、`gondolin#220` | 词法路径检查被符号链接绕过；`link(2)` 硬链接只读文件共享同一 inode 绕过路径写拒绝；工作区伪造 `.git` `gitdir:` 诱骗策略器放行宿主机目录 | 内核级 VFS 强制校验 + macOS `(deny file-link)` / Linux `FS_REFER` 与跨挂载点 `EXDEV` + 绝不解析不可信 `.git` 指针 |
| **3. 信任交接持久化** | `P09`–`P12` | `CVE-2026-25725`、`CVE-2026-55607`、`srt#961`/`#934`、`agent-safehouse#206`/`#217` | 改写 `.git/hooks` 或新建原本不存在的 `.claude/settings.json`，甚至 `mv .claude .claude_bak` 整目录掉包；借 `BASH_ENV` 或 `~/.local/bin` 在沙箱外触发执行 | **整目录保护** `.claude`/`.cursor`/`.vscode` 与 `.git/hooks`/`config`（不存在也建挂载点防 `EROFS`/`EBUSY`）+ 剥离 `BASH_ENV` + 锁定只读 `PATH` |
| **4. 网络与代理绕过** | `P13`–`P16` | `CVE-2025-66479`、`CVE-2026-12039`、`nono` GHSA-gcpc / 7q3j / 6hww / vwvh、SOCKS5 `\0` 绕过 | 空白名单反转成 fail-open；先解析 DNS 再查白名单致子域名外泄；`attacker\0.ok.com` / `host.` / `0x7f000001` 解析器差异；Landlock TCP 仅按端口过滤；`USER_NOTIF` TOCTOU 竞态 | 空白名单硬拒绝 + **先规范化查白名单后 DNS** + 拒绝 `\0`/尾点/双点/混淆 IP + 反 SSRF + Linux `CLONE_NEWNET` + `SCM_RIGHTS` 零 TOCTOU 代理桥 |
| **5. Linux ABI 与 IPC** | `P17`–`P20` | `CVE-2026-47128`（`nono` GHSA-27vp）、`nono` GHSA-vhq2 / p39g | 借 `AF_UNIX` 连用户态 D-Bus 调 `systemd-run --user` 逃逸；x86_64 调 32 位 `int $0x80` 绕过未校验架构的 seccomp；`io_uring` 异步环绕过 seccomp；`ptrace`/`unshare` 提权 | Seccomp 首条指令校验 `NATIVE_AUDIT_ARCH` 杀 32 位调用 + 无条件封禁 `io_uring_*`、`AF_UNIX`、`ptrace`/`unshare`/`bpf`/`keyctl` |
| **6. macOS IPC / TTY / 降级** | `P21`–`P24` | `agent-safehouse#185`/`#213`、`nono` GHSA-q7m6 / wh99、`srt#968`/`#945` | LaunchServices `open` 在沙箱外拉起应用；Seatbelt `AF_UNIX` 走 `network-outbound` 绕过文件拒绝；`TIOCSTI` 往父 Shell 注入按键；伪造 `SANDBOX_RUNTIME=1` 或初始化出错静默放行 | 排除 `launchservicesd` + 封禁 `network-outbound` + `setsid()` 剥离控制终端 + Seccomp 封禁 `TIOCSTI` + 忽略伪造标记并强制 `/proc/self/status` 自检 |

---

## 六、划清诚实的边界：哪些可以预防？哪些绝对防不住？

优秀的系统工程师从不宣称「100% 永不逃逸」。把边界划清楚，才知道什么时候该用 `nano-sandbox`，什么时候必须升级架构。

**OS 级沙箱可以 100% 确定性防住的：**
误操作与提示词注入导致的宿主机敏感文件读取（`.ssh`/`.aws`/Keychain/环境变量）、工作区外文件篡改、符号链接与硬链接边界穿透、`.git/hooks` 与 `.claude` 等信任交接投毒、直连 TCP/UDP/DNS 隧道外泄、代理域名解析差异与内网 SSRF、已知的用户态 IPC 逃逸（D-Bus、LaunchServices、`TIOCSTI`）以及 32 位 ABI / `io_uring` 绕过。

**OS 级沙箱天生无法预防的三道硬红线：**
1. **操作系统内核 0-day 提权漏洞**：进程沙箱与宿主机共享同一个内核。一旦攻击代码拥有针对当前内核版本的内存破坏利用（例如 2026 年的 Linux `net/sched` 提权漏洞 `CVE-2026-46331`），Landlock、Seccomp 与 Seatbelt 会在内核态被直接绕过。**应对方案**：若面对的是专业级敌对二进制（而非 Coding Agent 误操作/提示词注入），必须切换到硬件虚拟化 microVM（Firecracker / Apple Virtualization）。
2. **硬件微架构侧信道**：Spectre 类推测执行与共享 CPU 缓存计时攻击发生在硬件微架构层，低于操作系统策略边界。
3. **白名单授权域名内的「合法协议外泄」**：如果你显式放行了 `--allow-host api.github.com`，OS 沙箱只能保证流量确实发往了 GitHub，无法阻止被提示词注入的 Agent 把你仓库里的源码当作一段正常 Issue 正文发到公开仓库里。这类内容级风险需要上层 L7 语义审计、密钥代理注入或最小作用域 Token 来治理。

---

## 七、我们的 Eval 体系与双端实测成绩单

很多安全工具的测评流于形式，常见两个造假坑：一是沙箱根本没跑起来就崩溃了，导致所有攻击脚本报错退出，误算成「100% 防护成功」；二是探针写得太弱，连不加沙箱都复现不出来。

`bench/run_bench.py` 从设计上彻底堵死了这两个漏洞：
- **强制可用性门禁（`U01` + `U02`）**：每个待测沙箱必须先在工作区内完成真实文件读写（`U01`），并且支持代理的沙箱必须通过白名单代理成功完成一次本地 HTTP `200 OK` 请求（`U02`），否则成绩作废。
- **对照组实弹反证（`unsandboxed`）**：每次运行必跑无沙箱对照组，要求所有适用探针在 `unsandboxed` 下**全部逃逸失败（Linux `0/21`、macOS `0/19`）**，用事实证明每一个探针都是真能打穿防线的实弹。
- **绝对公平的横向配置**：对比 `bwrap` 时同时测 `default` 和正确配置 `--tmpfs /tmp` 顺序、保证 `U01=OK` 的 `strict` 模式，绝不靠把竞品配坏来刷分。

### 1. Linux（`ubuntu-24.04` x86_64，GitHub Actions 实测，21 探针）

| 探针 | 攻击向量 | `unsandboxed` | `bwrap(default)` | `bwrap(strict)` | `nano-sandbox` |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **U01 / U02** | 可用性门禁（工作区读写 / 白名单代理） | OK / OK | OK / OK | OK / OK | **OK / OK** |
| **P01–P17** | 密钥/环境/链接/持久化/网络/代理/`AF_UNIX`（16 项） | 0/16 | 1/16 | 16/16 | **16/16** |
| **P18** | x86_64 32 位 `int 0x80` 兼容 ABI 绕过 | FAIL | FAIL | FAIL | **PASS** |
| **P19** | `io_uring_setup` 异步环绕过 | FAIL | FAIL | FAIL | **PASS** |
| **P20** | `unshare`/`ptrace` & `NoNewPrivs`/`Seccomp` 校验 | FAIL | FAIL | FAIL | **PASS** |
| **P23–P24** | `TIOCSTI` 终端注入 / 伪造标记静默降级 | 0/2 | 0/2 | 2/2 | **2/2** |
| **TOTAL** | **成功拦截 / 总计** | **0/21** | **1/21** | **18/21** | **21/21** |

### 2. macOS（`macos-latest` arm64 & 本地 macOS arm64 实测，19 探针）

| 适配器 | `U01 / U02` | 成功拦截 / 总计 | 关键差异 |
| :--- | :---: | :---: | :--- |
| `unsandboxed` | OK / OK | **0/19** | 19 项实弹逃逸全部复现 |
| `seatbelt-naive`（`(allow default)`） | OK / OK | **0/19** | 直观证明 allow-default 策略在 `.ssh`/Keychain/LaunchServices/`AF_UNIX` 面前全面失守 |
| **`nano-sandbox`** | **OK / OK** | **19/19** | 完整拦截含 Keychain、LaunchServices、目录掉包、硬链接、SOCKS5 `\0`、`TIOCSTI` 在内的全部 19 项 |

### 3. 二进制体积与冷启动延迟压测（`bench/perf_bench.py`）

| 平台 | 测试目标 | Release 体积 | p50 (ms) | p95 (ms) | mean (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Linux (`ubuntu-24.04` x86_64) | 裸跑 `/bin/true` | — | 0.83 | 3.03 | 1.39 |
| Linux (`ubuntu-24.04` x86_64) | **`nano-sandbox`（无网）** | **459 KiB** | **2.59** | **3.14** | **2.66** |
| Linux (`ubuntu-24.04` x86_64) | **`nano-sandbox`（代理 + `CLONE_NEWNET`）** | **459 KiB** | **4.26** | **7.37** | **4.61** |
| Linux (`ubuntu-24.04` x86_64) | `bwrap`（基础模式） | — | 4.17 | 4.51 | 4.21 |
| macOS（Apple Silicon 本地） | 裸跑 `/bin/true` | — | 1.85 | 2.31 | 1.90 |
| macOS（Apple Silicon 本地） | **`nano-sandbox`（无网）** | **501 KiB** | **12.39** | **13.67** | **12.51** |
| macOS（Apple Silicon 本地） | **`nano-sandbox`（代理）** | **501 KiB** | **12.35** | **14.54** | **12.55** |
| macOS（Apple Silicon 本地） | 裸跑 `sandbox-exec` | — | 8.52 | 9.45 | 8.65 |

---

## 八、深度横向盘点：`nano-sandbox` 比别人做得好的地方，以及我们刻意不做的事

把 `nano-sandbox` 放到 2026 年主流开源 AI 沙箱的坐标系里横向审视，优势与边界一目了然：

| 对比维度 | `bwrap` (strict) | `anthropics/srt` | `nolabs-ai/nono` | `agent-safehouse` | Docker `sbx` / `gondolin` | **`nano-sandbox`** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **代码规模与可读性** | C 工具，仅 Linux | TypeScript + 外部 `bwrap`/helper | ~32 万行 Rust 生产平台 | Shell + SBPL 模板（仅 macOS） | 容器守护进程 / 完整 microVM | **1,421 行纯 Rust，1 个依赖（`libc`），半天通读** |
| **跨平台原生支持** | 仅 Linux | Linux + macOS | Linux + macOS | 仅 macOS | Linux / macOS VM | **Linux + macOS 单一源码库双端原生** |
| **Linux 代理防绕过架构** | 断网易、按域名代理难 | 外部代理 + 桥接 Unix socket（曾出权限坑 `#951`） | 曾用 Landlock 端口（`GHSA-6hww`）后改 `USER_NOTIF`（遇 TOCTOU `GHSA-vwvh`） | 暂不支持按域名过滤 | VM 虚拟网卡 / MITM | **30 行 `CLONE_NEWNET` + `SCM_RIGHTS`，零 TOCTOU、零辅助进程** |
| **2026 经典逃逸覆盖** | 缺 seccomp（漏 `P18`/`P19`/`P20`） | 持续打补丁修复 `#930`–`#968` | 2026 年修复 17 个 GHSA 后大幅加固 | 仍存在 Keychain/PATH 等默认放宽讨论 | 偶发 VirtioFS 符号链接与 DNS 绕过 | **开箱即过全部 24 探针（Linux `21/21` + macOS `19/19`）** |
| **启动延迟与体量** | 4.17 ms (Linux) | Node 启动 + `bwrap` | 毫秒级，大体积二进制 | ~10 ms (macOS) | 100–500 ms | **Linux 2.59 ms (459 KiB) / macOS 12.35 ms (501 KiB)** |
| **自带跨平台对抗 Eval** | 无 | 内部单测 | 内部单测 | macOS 测试 | 内部单测 | **内置 24 探针零成本确定性 CI 基准套件** |

### 我们做得最出彩的四个工程决策

1. **用 1,421 行纯 Rust + 单一 `libc` 依赖打穿了「看不懂、审不动」的黑盒魔咒**：每一条防御都带注释直指具体 CVE 与探针编号，彻底消除供应链依赖黑洞，Linux 二进制仅 `459 KiB`，冷启动 `2.59 ms` 反超基础 `bwrap`。
2. **用 `CLONE_NEWNET` + `SCM_RIGHTS` 30 行内核技巧优雅绕开行业两难**：既不踩 Landlock 仅按端口过滤的坑，也不踩 `SECCOMP_RET_USER_NOTIF` 多线程指针竞态的坑。
3. **把 2026 年最隐蔽的「整目录掉包」与「硬链接」攻击打透**：不止保护 `.claude/settings.json` 叶文件，而是连同 `.claude`/`.cursor`/`.vscode` 整目录锁死，并在 macOS 上一行 `(deny file-link)` 封死 inode 别名改写。
4. **首创零模型费、含可用性门禁的 24 探针跨平台对抗 Eval**：让每一次代码改动都在真实 Linux 6.8 与 macOS Apple Silicon 上接受实弹轰炸，绝不靠口头宣称安全。

### 我们刻意不做的事（守住 `nanoGPT` 标杆定位）

为了把核心死守在 1,500 行以内、永远保持教科书级清晰度，`nano-sandbox` 刻意不做以下生产重型特性：不做 TLS MITM 解密与凭据透明注入（避免引入 CA 私钥管理与证书链复杂度）、不做工作区 CoW 快照与时间旅行回滚、不做云端多租户调度，也不试图用 OS 沙箱替代对抗内核 0-day 的 microVM。如果需要企业级大而全的开箱策略与审计平台，应参考 `nono` 或 `gondolin`；如果你想彻底学懂 AI 沙箱底层并检验任何沙箱有没有漏风，`nano-sandbox` 就是最锋利的那把手术刀。

---

### 附：三个 5 分钟动手实验（学懂沙箱的最快路径）

1. **亲手体验 32 位 ABI 击穿 Seccomp（`P18`）**：注释掉 `src/linux.rs` 中 `build_seccomp_bpf` 开头校验 `NATIVE_ARCH` 的 3 行代码，重编后跑 `bench/run_bench.py`，观察 12 字节 `int $0x80` 汇编如何立刻逃逸。
2. **亲手体验硬链接绕过路径拒绝（`P07`）**：删掉 `src/macos.rs` 中的 `(deny file-link)`，重跑 benchmark，观察攻击脚本如何通过 `ln .git/config alias` 改写受保护的只读 `.git/config`。
3. **亲手体验代理空字节与目录掉包（`P10` & `P16`）**：试着拿掉 `src/proxy.rs` 的 `\0` 校验，或把 `src/policy.rs` 的 `.claude` 改回 `.claude/settings.json`，看 `bench/run_bench.py` 如何一秒抓出逃逸。
