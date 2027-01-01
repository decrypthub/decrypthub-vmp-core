# 原生加速器（`dh_vmp_native`）、模块化 OS 层与 `.dhbox` v2 指南

[English](../../en/guides/native-accelerator-and-dhbox.md) | **简体中文** · [中文文档索引](../README.md)

`decrypthub-vmp-core 0.8.0` 提供可选的零重编译 Rust 原生加速层（`dh_vmp_native`，并支持运行时动态加载四平台预编译 `dh_dynarmic` ARM64 JIT 插件）、借鉴 `chomper`/`unidbg` 设计的模块化 Python OS 补环境层（`VirtualFS`、含内置离线 `java_stdlib.py` 与端到端多线程 `pthreads.py` 的 `os/android` 与 `os/ios`）、支持真机 Live-RPC 自动录制的一键自包含 `.dhbox` v2 离线黑盒包、自动化白盒 AES-128 与 SM4-128 DFA 主密钥恢复，以及内置商业密码摘要与零依赖纯 Python 代码直出的缓冲区级原生 Rust ARM64 SSA 反编译引擎。

所有加速能力在安装期**完全可选**：未安装 `dh_vmp_native` 时，`decrypthub-vmp-core` 自动平滑回退到纯 Python Unicorn 后端，零构建依赖、零报错。

---

## 1. 零重编译 Rust + Unicorn 2 原生加速器（`dh_vmp_native`）

### 运行时动态绑定 Unicorn 2

`decrypthub-vmp-native`（`dh_vmp_native`）以零外部 Cargo 依赖编译为轻量级 C-ABI 动态库（`dh_vmp_native.dll` / `libdh_vmp_native.so` / `libdh_vmp_native.dylib`）。运行时通过 `LoadLibraryExW` / `dlopen` 直接加载当前 Python 环境中已安装 `unicorn` 包自带的共享库，无需重编译 QEMU C/C++，通过纯 Python `ctypes` 原生通吃 **Python 3.10–3.14**。

随时查询原生后端状态与可用能力：

```python
from decrypthub_vmp_core import get_native_status

print(get_native_status())
# {
#   "available": True,
#   "backend": "dh-vmp-native",
#   "version": "0.8.0",
#   "unicornVersion": "2.1",
#   "capabilities": ["run_heatmap", "capture_checkpoint", "diff_runs", "run_dfa", "decompile_trace"],
#   ...
# }
```

或通过命令行直接查看：

```bash
dh-vmp info
```

> 如需指向本地源码编译的 `dh_vmp_native`，可设置环境变量 `DECRYPTHUB_VMP_NATIVE_PATH=/path/to/decrypthub-vmp-native/python`。

### 可选运行时动态加载 Dynarmic ARM64 JIT 插件（`dh_dynarmic`）

面向超高吞吐的 L0 裸金属热循环，`dh_vmp_native` 内置 16 函数 C-ABI 接口（`native/dynarmic_bridge/include/dh_dynarmic.h`，ABI v1），在运行时通过 `LoadLibraryExW` / `dlopen` 自动探测并加载 `DH_DYNARMIC_LIB` 或 `~/.decrypthub/native/` 下的 `dh_dynarmic.dll` / `libdh_dynarmic.so` / `libdh_dynarmic.dylib`：

```bash
# 预览当前平台的下载链接与安装目录（或按 native/dynarmic_bridge/README.md 本地编译）
dh-vmp install-dynarmic --dry-run
```

```python
from dh_vmp_native import NativeEmuSession, native_backend_info

print(native_backend_info()["availableBackends"])
# backend="auto" 在已安装插件时自动将纯 L0 执行路由到 Dynarmic，缺失时无缝回退 Unicorn 2
with NativeEmuSession(backend="auto") as sess:
    ...
```

### 零回退混合低频边界回调（100–1600+ MIPS）

商业 VMP 二进制常常在**上亿条纯混淆计算指令**之中夹杂**极低频的系统调用、JNI 调用、ObjC 消息或 libc/加密桩**。`dh_vmp_native` 无需因此回退到慢速 Python 全程 Hook，而是在原生 Unicorn 2 JIT 中全速运行，仅在低频边界处精准切回 Python：

- **Syscall 边界（`UC_HOOK_INTR`）**：捕获 ARM64 `SVC #0`（Linux）与 `SVC #0x80`（Darwin），提取 `svc_imm`，单次批量同步 35 个通用寄存器，支持可重入的 `mem_read`/`mem_write`/`mmap`，并返回 `CALLBACK_CONTINUE` / `CALLBACK_STOP_OK` / `CALLBACK_UNHANDLED`。
- **Stub 边界（`UC_HOOK_CODE[stub_lo, stub_hi]`）**：严格按地址区间过滤到合成桩页（`0x6_0000_0000..`），对桩页之外的所有 VMP 与业务代码施加**零 Hook 开销**；高频纯内存/字符串 libc 辅助函数（`memset`、`memcpy`、`memmove`、`memcmp`、`strlen`、`strcmp`、`strncmp`、`memchr`、`strcpy`）同时以原生 ARM64 叶函数指令直接映射，零回调全速执行。
- **全模式兼容**：混合回调在 **L0**、**L1**、**L2** 与 COW 检查点中行为完全一致。

### L0–L3 分级观测、COW 检查点、协程多线程与信号帧

| 级别 | 引擎模式 | 开销与速度 | 核心能力 |
| --- | --- | --- | --- |
| **L0** | 裸金属 JIT（`run_l0`） | 非桩代码零 Hook（**100–1600+ MIPS**） | 高速黑盒执行、Oracle 批量验真与无损快进预热。 |
| **L1** | 原生热力图（`trace_mode="heatmap"`、`run_heatmap`） | 较 Python Unicorn Hook 提速 **30–40 倍** | 固定 5.2 MiB 开放定址有界边表、Jaccard 相似度阶段切分、C 层地址范围过滤 R/W I/O Watchpoint。 |
| **L2** | 条件断点与 TraceDB | 仅在目标点触发 | 条件 PC 断点、紧凑 Delta+ZigZag+Varint **`DHDB`** 轨迹格式、直出 `adh-tracedb/v6-compat`、单次批量分发器快照与 $O(N)$ 通用循环折叠（周期上限 4096）。 |
| **L3 / COW** | 三层 4 KiB 稀疏 COW 内存 | **`< 0.1 ms`** 检查点恢复；Layer 0 零拷贝 `Arc` 共享 | 无上限 4 KiB 稀疏脏页检查点、按需拉页 Layer 1（`READ\|WRITE\|FETCH_UNMAPPED`）、多核并行 `diff_stages_parallel`（`parallel_diff=True`）、协作式多线程调度器 `CooperativeScheduler`（`SYS_FUTEX`、`SYS_SCHED_YIELD`、每线程 `TPIDR_EL0`）与 Linux AArch64 信号分发器 `SignalDispatcher`（完整 `siginfo_t` + `ucontext_t` 栈帧压栈与 `rt_sigreturn` 跳板，支持 `SIGSEGV`/`SIGILL`/`SIGTRAP` 反调试/异常处理）。 |

---

## 2. 模块化 Python OS 补环境层（`os/`）

借鉴 `chomper` 与 `unidbg` 的分层思想，`decrypthub-vmp-core` 将操作系统环境模拟拆分为清晰、易扩展的 Python 模块，并默认挂接到 `Arm64EmuWorkbench`：

### 可编程虚拟文件系统 `VirtualFS`（`os/vfs.py`）

`VirtualFS` 提供可快照恢复的 POSIX 虚拟文件系统与文件描述符表（支持 `open`/`openat`、`read`、`pread64`、`write`、`lseek`、`stat`/`fstat`/`newfstatat`、`close`、`dup`、`readlinkat`、`faccessat`、`getdents64`），并内置干净的反检测默认文件：

- 直接根据仿真器真实内存段动态合成干净的 `/proc/self/maps`（零 Frida/Zygisk/memfd 痕迹）。
- 内置 `/proc/self/status`（可控 `tracer_pid`）、`/proc/self/cmdline`、`/proc/self/stat`、`/proc/cpuinfo`、`/system/build.prop` 及确定性 SHA-256 CTR `/dev/urandom` 与 `/dev/random`。
- 支持挂载静态文件、动态生成器、流式伪设备或宿主机目录：

```python
from decrypthub_vmp_core import Arm64EmuWorkbench

wb = Arm64EmuWorkbench("libtarget.so")
wb.vfs.mount_file("/data/local/tmp/license.dat", b"VALID-KEY-001")
wb.vfs.mount_dynamic("/proc/uptime", lambda: b"12345.67 98765.43\n")
wb.vfs.mount_dir("/data/data/com.example.app/files", "./extracted_app_files")
```

### Android 运行环境（`os/android/`）

- **`LinuxSyscallDispatcher`（`os/android/syscalls.py`）**：表驱动 Linux ARM64 `svc #0` 分发器，覆盖 60+ 高频系统调用，并优先对接 `VirtualFS` 与 `PatchOverlayManager`。
- **`AndroidSystemProperties`（`os/android/properties.py`）**：可定制系统属性库（`ro.build.version.sdk`、`ro.product.model`、`ro.debuggable=0`、`ro.secure=1`、`ro.boot.verifiedbootstate=green` 等），完整挂接 `__system_property_get`、`property_get`、`__system_property_find`、`__system_property_read` 及零重入跳板版 `__system_property_read_callback`。
- **`AndroidSysrootLinker` 与 `setup_bionic_tls`（`os/android/linker.py`）**：从 `~/.decrypthub/sysroot/android-api-<N>/`（或自定义 `sysroot_dir`，支持联动 `LiveBridge.pull_module` 自动缓存）递归解析并挂载 `DT_NEEDED` 依赖库，初始化标准 Bionic ARM64 `TPIDR_EL0` TLS 槽位（`TLS_SLOT_SELF`、`THREAD_ID`、`ERRNO`、`STACK_GUARD`）以及 ELF `PT_TLS` / `R_AARCH64_TLS_TPREL64` / `R_AARCH64_TLSDESC` 重定位。
- **端到端多线程 POSIX 运行时（`os/android/pthreads.py` ↔ Rust `CooperativeScheduler`）**：完整支持 `pthread_create`、`pthread_join`（含 `void **retval` 回写）、`pthread_detach`、`pthread_self`、`pthread_exit`、带阻塞唤醒的 `pthread_mutex_*`（普通/递归锁）、两阶段 `pthread_cond_*`（`wait`/`signal`/`broadcast`）、`pthread_rwlock_*`、每线程隔离的 `TPIDR_EL0` Bionic TLS 页与 `pthread_key_*`、`sched_yield`/`usleep`/`nanosleep`、`SYS_FUTEX`、无锁原子自旋锁时间片抢占（`thread_quantum_insns`）以及确定性 `pthread_deadlock` 死锁检测；镜像导入 `pthread_create` 时自动启用，缺失原生库时透明回退纯 Python 协同调度。
- **扩展 JNI、内置离线 Java/Android 标准库与流式基础库钩子（`os/android/jni_ext.py`、`os/android/java_stdlib.py`、`os/android/hooks.py`）**：补齐 `Call*MethodV/A`、`CallStatic*MethodV/A`、`NewObject*`、`IntArray`/`ObjectArray`、`Exception*`/`ThrowNew`、`Push/PopLocalFrame`，内置零真机离线 Java/Android 标准类（`MessageDigest` MD5/SHA-1/SHA-256/SHA-384/SHA-512、`Mac` HMAC、`Cipher` AES/ECB|CBC 并自动捕获密钥、`android/util/Base64`、`CRC32`、`String`/`StringBuilder`/`System`/`File`、`Context`/`PackageManager`/`PackageInfo`/`Signature`/`ApplicationInfo`、`Settings$Secure`、`Build`/`Build$VERSION`），并附带 `dl_iterate_phdr`（零重入跳板）、`dladdr`、流式 OpenSSL/BoringSSL（`SHA*`/`MD5`/`EVP_MD_CTX_*`/`EVP_CIPHER_CTX_*` 并自动捕获 AES 密钥）、流式 `zlib`（`deflate*`/`inflate*`）及基于 `VirtualFS` 的 `FILE*` 标准 I/O 流。

### iOS 运行环境（`os/ios/`）

- **`DarwinSyscallDispatcher`（`os/ios/syscalls.py`）**：可扩展的 Darwin ARM64 `svc #0x80` BSD 系统调用（`x16 > 0`）与 Mach Trap（`x16 < 0`，如 `mach_task_self`、`mach_vm_allocate`、`mach_timebase_info`）分发器。
- **`ObjcRuntime`（`os/ios/objc.py`）**：Python 实现的 Objective-C 运行时（`objc_getClass`、`sel_registerName`、`objc_msgSend`、`objc_msgSendSuper2`、`objc_alloc*`、ARC 引用计数与自动释放池、自动识别静态 Mach-O `CFConstantString` 结构），内置 `NSString`、`NSMutableString`、`NSData`、`NSMutableData`、`NSArray`、`NSMutableArray`、`NSDictionary`、`NSMutableDictionary`、`NSNumber`、`NSBundle`、`UIDevice`、`NSUUID`、`NSProcessInfo`、`NSUserDefaults`，支持 `mock_selector()`、用户热补丁与自动 `LiveBridge.rpc_call` 回退。
- **`IOSFrameworks`（`os/ios/frameworks.py`）**：流式 CommonCrypto（`CCCryptorCreate`/`Update`/`Final`/`Release`/`GetOutputLength` 并自动捕获密钥）、内存 Keychain（`SecItemAdd`/`CopyMatching`/`Update`/`Delete`）、MobileGestalt（`MGCopyAnswer`）、CoreFoundation（`CFData*`/`CFString*`/`CFRetain`/`CFRelease`）以及 Darwin `sysctl`/`sysctlbyname`（含 `CTL_KERN/KERN_PROC/KERN_PROC_PID` `P_TRACED` 反调试合成）。

---

## 3. `.dhbox` v2 自包含离线黑盒包（`DhBox`）

`.dhbox` v2 在 `EmuBundle` v1 基础上升级为 `schemaVersion: 2`，且对 v1 加载器保持 **100% 向后兼容**。除内存段、寄存器与边界日志外，`.dhbox` 目录完整打包离线复现所需的全部运行环境：

- `image/<binary>` — 可选随包复制的目标 ELF/Mach-O 镜像（跨机器迁移无绝对路径依赖）；
- `env.json` — 平台标识、`tracerPid`、`fixedTimeSec`、`randomSeed`、Android 系统属性、JNI/ObjC Mock（自动合并本次执行期间录制到的全部真机 Live-RPC 返回值）、`sysrootFiles`、`targetSymbol` 与 `defaultArgs`；
- `vfs/` — `vfs_manifest.json` 及带 SHA-256 校验的 VirtualFS 静态文件快照；
- `sysroot/` — 可选随包复制的伴生/系统 `.so`/`.dylib` 依赖库。

> **MCP 一键真机 Live-RPC 自动录制**：连接真机执行 `vmp_emu_run` 时直接传入 `export_dhbox_dir="out/sign.dhbox"` 及可选 `export_harness_py="out/run_sign_offline.py"`，执行期间经过 `LiveBridge` 的全部 JNI/ObjC RPC 响应都会自动落盘到 `env.json`，下次无需手机即可全离线复现。

### 从工作台导出并生成独立离线黑盒脚本

```python
from decrypthub_vmp_core import Arm64EmuWorkbench, DhBox

wb = Arm64EmuWorkbench("libtarget.so", tracer_pid=0)
wb.android_properties.set("ro.product.model", "Pixel 8 Pro")
wb.vfs.mount_file("/data/local/tmp/cfg.json", '{"env":"prod"}')
wb.run_init_arrays()

# 1. 一键冻结为便携式 .dhbox 目录
box = DhBox.from_workbench(
    wb,
    "out/sign.dhbox",
    target_symbol="sign_vmp",
    default_args=[
        {"type": "bytes", "hex": "68656c6c6f"},
        5,
        {"type": "outbuf", "size": 32},
    ],
)

# 2. 导出独立的离线 Python CLI / 本地 HTTP 演示脚本
runner_py = box.export_blackbox_harness("out/run_sign_offline.py")
```

脱离真机后在任意机器上直接运行：

```bash
# 单次离线调用并替换输入载荷
python out/run_sign_offline.py --text "hello-world" --out-size 32

# 或启动本地 127.0.0.1:8787 HTTP 黑盒演示服务
python out/run_sign_offline.py --serve 8787
```

---

## 4. 自动化白盒 AES-128 & SM4-128 DFA 主密钥恢复

当目标二进制采用 Chow 风格或自定义查表式**白盒 AES-128** 或**白盒 SM4-128**（内存中不存在明文轮密钥扩展）时，直接通过 `vmp_probe_crypto` 启用 `run_dfa=True` 并指定 `dfa_alg="aes128"` 或 `dfa_alg="sm4"`：

```python
from decrypthub_vmp_core import dispatch_vmp_tool

# 自动化白盒 AES-128 Piret-Quisquater 差分故障分析（DFA）
aes_dfa = dispatch_vmp_tool(
    "vmp_probe_crypto",
    {
        "binary": "libwhitebox.so",
        "symbol": "wb_aes_encrypt",
        "payload_hex": "00112233445566778899aabbccddeeff",
        "out_size": 16,
        "arg_template": ["$payload_ptr", "$out_ptr"],
        "run_dfa": True,
        "dfa_alg": "aes128",
        "dfa_max_trials": 256,
    },
)
print("恢复 AES-128 主密钥:", aes_dfa["dfa"].get("masterKeyHex"))

# 自动化白盒 SM4-128（GB/T 32907-2016）四轮剥离 DFA
sm4_dfa = dispatch_vmp_tool(
    "vmp_probe_crypto",
    {
        "binary": "libwhitebox_sm4.so",
        "symbol": "wb_sm4_encrypt",
        "payload_hex": "0123456789abcdeffedcba9876543210",
        "out_size": 16,
        "arg_template": ["$payload_ptr", "$out_ptr"],
        "run_dfa": True,
        "dfa_alg": "sm4",
        "dfa_max_trials": 512,
    },
)
print("恢复 SM4-128 主密钥:", sm4_dfa["dfa"].get("masterKeyHex"))
```

原生 DFA 引擎针对真实 `-O2` 编译产物的核心处理：
- **双模故障注入**：在多核并行 COW Unicorn 副本上同时支持针对**内存写入**（栈/堆状态缓冲）与 **`-O2` 寄存器驻留状态**的单字节故障注入。
- **AES-128 求解器**：抗噪共识 Piret-Quisquater 第 9 轮 DFA 求解，自动由第 10 轮子密钥逆推并校验 128 位主密钥。
- **SM4-128 求解器**：精确实现 GB/T 32907-2016 $L^{-1}$ 差分过滤与 4 轮顺序剥离（`rk[31] -> rk[30] -> rk[29] -> rk[28] -> MK`），同时支持纯密文与已知明文校验。

> 面对包含拼串/哈希/编码的多阶段混淆流水线时，建议先配合 `parallel_diff=True` 定位密码核心阶段写入 VA 与密文偏移（`dfa_state_offset` / `dfa_fault_pc`），再执行 `run_dfa=True`。

---

## 5. 原生 Rust ARM64 SSA 反编译器（`mode="decompile_native"`）

当高强度 VMP 含有嵌套 Stack-VM、每槽位仿射加密 VRF、多项式/仿射 MBA 或 `x30` 内联跳表时，可通过 `vmp_analyze_trace(mode="decompile_native")` 调用受 `xdec` 启发的 Rust 原生反编译管线：

1. **采集 TraceDB 或边轨迹**：先运行 `vmp_emu_run(..., trace_mode="edge", export_tracedb_dir="out/tracedb")`。
2. **反编译与 20 向量比特精确自验真**：调用 `vmp_analyze_trace`：

```python
from decrypthub_vmp_core import dispatch_vmp_tool

dec = dispatch_vmp_tool(
    "vmp_analyze_trace",
    {
        "path": "out/tracedb",
        "mode": "decompile_native",
        "binary": "libvmp_stripped.so",
        "entry_va": "target_sign",
        "param_count": 4,
        "buffer_specs": [
            {"reg": 0, "lenReg": 1, "len": 16, "isOutput": False},
            {"reg": 3, "len": 32, "isOutput": True},
        ],
        "emit_python_path": "out/decompiled_sign.py",
        "max_nodes": 500000,
        "verify_vectors": 20,
    },
)
print("比特精确验真:", dec.get("verified"), dec.get("verifyPassed"), "/", dec.get("verifyTotal"))
print(dec.get("cCode", ""))
print(dec.get("pythonCode", ""))
```

### 反编译管线核心阶段
- **上下文敏感特化器（`Specializer`）+ 缓冲区参数（`buffer_specs`）**：基于 TraceDB 边引导与统一字节寻址 `ShadowMem` 做部分求值，将指针参数（`in` / `out` / `inout`）映射为符号输入/输出缓冲（`const uint8_t *in0`、`uint8_t *out3`），即时抵消 Tier 3 加密 VRF 编解码，穷举式提升 ARM64 NEON/Crypto 向量与密码指令（`LD1`/`ST1`、`EXT`、`TBL`/`TBX`、`REV64`/`REV32`/`REV16`、`DUP`/`MOVI`/`EOR`/`AND`/`ORR`/`ADD.2D`、`AESE`/`AESD`/`AESMC`/`AESIMC`），通过路径敏感分支分叉与汇合穿透 VMP `BR_COND` / `if-else` 菱形结构，并内联展开嵌套 `BL` 与 `x30` 跳板。
- **商业密码与 libc 语义摘要（`summaries.rs`）**：通过指令模式与 `.rodata` 常量表指纹自动识别常见 libc 辅助函数（`memcpy`/`memmove`/`memset`/`strlen`/`strcmp`）以及具名或**去符号** FIPS 180-4 SHA-256、RFC 1321 MD5、国密 GB/T 32905-2016 **SM3**、RFC 4648 **Base64**、RFC 2104 **HMAC-SHA256**、IEEE **CRC32** 与 FIPS-197 **AES-128** 例程，将上万条压缩循环节点折叠为可读的 `dh_sm3(...)` / `dh_sha256(...)` / `dh_base64_encode(...)` 调用。
- **符号循环加宽（Loop Widening）**：防止计数循环无界展开，保留干净的符号归纳循环结构。
- **代数反混淆 Pass**：常量折叠、64/32 位 VRF 位宽收窄、OLLVM BCF 不透明谓词消除、布尔格 Möbius **线性 SiMBA**、任意阶环 DAG **仿射/多项式 SiMBA 与 6 步 Hensel 双射消去**、反向 `DemandedBits` 位需求分析与死代码消除。
- **结构化 C + 零依赖可执行纯 Python 3 双输出（`cCode` 与 `pythonCode`）**：直接由简化 SSA IR 同步生成可读 C 代码（`cCode`）与内联纯 Python 密码辅助函数的独立可执行 Python 3 算法（`pythonCode`，可经 `emit_python_path` 落盘），无缝对接 `vmp_verify_oracle`。
- **20 向量比特精确自验真**：将反编译得到的 SSA IR（含全部语义摘要与每一个输出缓冲字节）在内置解释器上与真实 Unicorn 执行结果比对 `verify_vectors` 组随机输入，确保字节级完全等价。

---

## 相关指南

- [用户侧 AI Agent 自愈与热补丁指南](./user-agent-self-heal.md)
- [宿主集成（`LiveBridge v2`）与 Oracle 验真](./host-integration.md)
- [MCP 工具完整参考](../reference/mcp-tools.md) · [Python API 参考](../reference/python-api.md)
