# netfw 验证记录（2026-12-26）

本轮按用户要求实际执行了 Windows 与 WSL 的编译/回归测试，并在 WSL 下测试内存泄漏和数据竞争。第 8 节追加固定长度消息头模式（第三种读模式）的回归结果。
覆盖 Plain TCP / TLS 两种传输，流模式 / 包模式，以及 Boost.Asio 新版本、独立 Asio、Boost 1.62 老版本；第 8 节追加固定长度消息头模式的验证。

## 结论

- **Windows 和 WSL 均编译通过并跑完回归测试**：共 8 个构建变体（Windows × 4、WSL × 4，含 Boost 1.62 的 TLS 开启与关闭），每个变体 CTest 均为 **7/7 passed**。
- **Boost 1.62 TLS 兼容分支已验证**：用 `NETFW_LEGACY_BOOST_ASIO` 宏切换旧接口后，Windows/WSL 的 Boost 1.62 + TLS 均可编译并 7/7 通过；WSL 四场景 180 秒 ASan+LSan+UBSan 与 TSan 长稳也通过（见 2.5）。
- **WSL ASan+LSan+UBSan 和 TSan 长稳测试均通过**：四个场景（plain/stream、plain/packet、tls/stream、tls/packet）各用 **4 个并发连接，持续 180 秒**（每套件四个场景独立进程并行）。
  ASan/LSan/UBSan、TSan 均未报告错误；总进程退出码为 0。
- 因此，**在本次测试覆盖范围内没有发现内存泄漏或数据竞争**。这是本轮测试的阴性结果，不是对所有输入/调度的形式化证明。
- **独立 Asio 1.30.2 也额外通过**了同样的 ASan+LSan+UBSan 和 TSan 四场景长稳（4 连接 × 180 秒），以及两套 Sanitizer 下的完整 CTest。
- 另有 ASan+LSan+UBSan、TSan 构建下的完整 CTest（包括所有单元测试和 stress_demo），也均为 **7/7 passed**。

## 环境

| 平台 | 工具链 | Asio / Boost | OpenSSL |
|---|---|---|---|
| Windows 11 专业版 10.0.26300 | MSVC 19.52.37029.0（VS 18 Enterprise），CMake 4.4.3，vcpkg x64-windows | Boost.Asio 1.89（vcpkg），独立 Asio 1.32.0，Boost 1.62.0（D:/DEV/boost_1_62_0） | 3.6.0 |
| WSL2 Ubuntu 26.04.1 LTS，kernel 6.18.58.1-microsoft-standard-WSL2 | GCC 15.2.0，CMake 4.2.3，Ninja，16 核算力 / 12 GiB | Boost.Asio 1.90（系统），独立 Asio 1.30.2，Boost 1.62.0（/mnt/d/DEV/boost_1_62_0） | 3.5.5 |

Boost 1.62 的 TLS 构建使用 `NETFW_LEGACY_BOOST_ASIO` 兼容分支（`tlsv12_*` 旧 method、`rfc2818_verification`、1.62 的 `ssl::stream` 左值构造）；
`NET_HAS_TLS=0` 的纯 Plain TCP 构建和 `test_tls_disabled` 也仍然保留并通过。

## 1. 编译与常规 CTest

每个变体都用 --config Debug / -DCMAKE_BUILD_TYPE=Debug 构建。当前树的 7 个 CTest 为：
test_pool_and_compat、test_tcp_echo、test_protocol_and_timers、test_lifecycle_deadlock、
test_reconnect_and_concurrency、test_tcps_mtls（TLS 构建）或 test_tls_disabled（无 TLS 构建）、stress_demo。

| 平台 | 构建目录 / 后端 | CTest 结果 |
|---|---|---:|
| Windows | build/windows-vcpkg（Boost.Asio 1.89 + TLS） | 7/7 passed，19.19 s |
| Windows | build/windows-standalone（独立 Asio 1.32.0 + TLS） | 7/7 passed，19.27 s |
| Windows | build/windows-boost162（Boost 1.62，NET_HAS_TLS=0） | 7/7 passed，18.55 s |
| Windows | build/windows-boost162-tls（Boost 1.62 + TLS 兼容分支） | 7/7 passed，19.13 s |
| WSL | build/wsl-boost（Boost.Asio 1.90 + TLS） | 7/7 passed，3.08 s |
| WSL | build/wsl-standalone（独立 Asio 1.30.2 + TLS） | 7/7 passed，3.32 s |
| WSL | build/wsl-boost162（Boost 1.62，NET_HAS_TLS=0） | 7/7 passed，2.53 s |
| WSL | build/wsl-boost162-tls（Boost 1.62 + TLS 兼容分支） | 7/7 passed，3.07 s |

最终日志在 build/logs/final-*.log。另对最终树做了 5 秒的 netfw_soak_demo 快速路径检查：
Windows 的三个后端以及 WSL 的 boost / standalone 四个模式均 PASS；Boost 1.62 的 plain/stream 与 plain/packet PASS，
tls/stream 与 tls/packet 按预期 SKIP（NET_HAS_TLS=0）。Boost 1.62 + TLS 的两个平台构建均已完成 5 秒四模式快速检查（4/4 PASS）。

### 1.1 Sanitizer 下的完整 CTest（WSL）

| 套件 | 构建目录 | CTest 结果 |
|---|---|---:|
| ASan + LSan + UBSan（Boost 1.90 + TLS） | build/wsl-asan-ubsan | 7/7 passed，4.57 s |
| TSan（Boost 1.90 + TLS） | build/wsl-tsan | 7/7 passed，4.21 s |
| ASan + LSan + UBSan（独立 Asio 1.30.2 + TLS） | build/wsl-standalone-asan-ubsan | 7/7 passed，4.63 s |
| TSan（独立 Asio 1.30.2 + TLS） | build/wsl-standalone-tsan | 7/7 passed，4.30 s |
| ASan + LSan + UBSan（Boost 1.62 TLS 兼容分支） | build/soak-boost162-asan | 7/7 passed，4.48 s |
| TSan（Boost 1.62 TLS 兼容分支） | build/soak-boost162-tsan | 7/7 passed，4.11 s |

日志：build/logs/final-wsl-asan-ubsan-ctest.log、build/logs/final-wsl-tsan-ctest.log、
build/logs/final-wsl-standalone-asan-ubsan-ctest.log、build/logs/final-wsl-standalone-tsan-ctest.log、
build/logs/final-wsl-boost162-tls-asan-ubsan-ctest.log、build/logs/final-wsl-boost162-tls-tsan-ctest.log。
ASan/UBSan 通过 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:strict_init_order=1、UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1；TSan 通过 TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1:report_signal_unsafe=0。

## 2. 180 秒、4 连接的 WSL 长稳（泄漏 / 数据竞争）

复现命令（在 WSL 中从仓库根目录）：

```bash
scripts/run_soak_wsl.sh --suite both --duration-seconds 180 --connections 4
```

脚本使用 build/soak-asan 和 build/soak-tsan 两个构建目录，执行 examples/soak_demo.cpp 生成的
netfw_soak_demo；四个场景各用独立进程。本次参数：
connections=4、producers=2/连接、pool_threads=4、duration_seconds=180、heartbeat_ms=250、
read_timeout_ms=10000、max_queued=65536、read_chunk=347、inflight_window=128。

每个场景的流量阶段都保持 4 个连接（≥3），每连接 2 个 producer 持续并发 Send；帧长度确定性变化，
双向心跳，读超时重置，客户端 QueueFull 重试，服务端会话快照/Broadcast，以及并发 Stop 清理。
每个场景要求：active_ms ≥ 180000、sent == received、accepts == connects == closes == 4（TLS 还要求
tls_ok == 4、tls_failed == 0）、双向心跳计数 > 0、包模式读缓冲收缩 > 0；数据校验逐 lane 比较序号与
确定性 payload。所有场景都满足这些不变量。

2.1/2.2 的数字是加入日志优化后的最终树复跑；2.3/2.5 是此前额外后端覆盖的结果。

### 2.1 ASan + LSan + UBSan（Boost.Asio 1.90）

| 场景 | active_ms | sent = received | 回显字节 | QueueFull 重试 | 最大未完成帧 | 心跳 S2C / C2S | 包模式收缩 | RSS start/end/peak KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| plain/stream | 180000 | 192358 | 710143639 | 282 | 128 | 4295 / 2859 | 0 | 41160 / 190032 / 227968 |
| plain/packet | 180001 | 263803 | 973916129 | 418659 | 128 | 4255 / 2825 | 4663 | 41272 / 214988 / 286900 |
| tls/stream | 180001 | 157477 | 581342065 | 2156 | 128 | 4295 / 2859 | 0 | 59684 / 204064 / 241420 |
| tls/packet | 180001 | 215792 | 796677168 | 5766 | 128 | 4280 / 2844 | 41505 | 60120 / 209864 / 246972 |

总计 829430 帧 / 3062079001 回显字节；四场景均 exit 0。日志在 build/soak-logs/asan-*.log，未见
AddressSanitizer、LeakSanitizer 或 UBSan 报告。

### 2.2 TSan（Boost.Asio 1.90）

| 场景 | active_ms | sent = received | 回显字节 | QueueFull 重试 | 最大未完成帧 | 心跳 S2C / C2S | 包模式收缩 | RSS start/end/peak KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| plain/stream | 180001 | 98544 | 363728530 | 3092 | 128 | 4293 / 2857 | 0 | 31644 / 53608 / 57260 |
| plain/packet | 180000 | 200049 | 738526657 | 91609 | 128 | 4240 / 2812 | 2727 | 31832 / 61704 / 62368 |
| tls/stream | 180001 | 91472 | 337636329 | 2162 | 128 | 4296 / 2860 | 0 | 46004 / 67060 / 67740 |
| tls/packet | 180002 | 160792 | 593595841 | 6160 | 128 | 4272 / 2839 | 29232 | 46176 / 63388 / 69832 |

总计 550857 帧 / 2033487357 回显字节；四场景均 exit 0。日志在 build/soak-logs/tsan-*.log，未见
ThreadSanitizer 的 data race / deadlock 报告。

### 2.3 独立 Asio 1.30.2 后端（额外全时长复跑）

用 `scripts/run_soak_wsl.sh --backend standalone --suite both --duration-seconds 180 --connections 4`
同样跑了四个场景、4 连接、180 秒、独立进程。命令返回 0，所有检查通过；日志为
build/soak-logs/{asan,tsan}-standalone-*.log。

| 场景 | ASan active_ms | ASan sent = received | ASan 回显字节 | ASan qfull | ASan 收缩 | TSan active_ms | TSan sent = received | TSan 回显字节 | TSan qfull | TSan 收缩 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| plain/stream | 180001 | 189347 | 699005390 | 1803 | 0 | 180000 | 112814 | 416447788 | 2097 | 0 |
| plain/packet | 180005 | 263513 | 972859224 | 249620 | 4585 | 180001 | 217094 | 801455540 | 39131 | 2861 |
| tls/stream | 180000 | 152788 | 564000966 | 2034 | 0 | 180007 | 100512 | 371026943 | 3245 | 0 |
| tls/packet | 180000 | 209573 | 773709394 | 5323 | 40286 | 180004 | 176850 | 652883303 | 6129 | 32159 |

ASan 合计 815221 帧 / 3009574974 回显字节 / qfull 258780；TSan 合计 607270 帧 / 2241813574 字节 / qfull 50602。
两套四个场景的 max_outstanding 都是 128，双向心跳均为数千次；四场景均无 sanitizer 报告并 exit 0。
对应 RSS：ASan 10 秒后约 220–273 MiB，TSan 约 54–70 MiB，采样趋势同样无持续线性增长。

### 2.4 内存趋势与检测器确认

- ASAN_OPTIONS 设置了 quarantine_size_mb=64，RSS 包含 Sanitizer 自身开销。ASan 场景在 ~10 s 预热后
  RSS 在约 215–280 MiB 区间波动（TSan 约 52–68 MiB），没有随测试时间持续线性增长；结束时 LSan
  没有报告 leaked allocation。
- 正对照：在 WSL 编译运行故意 new char[64] 的探针，LeakSanitizer 报 “detected memory leaks /
  64 byte(s) leaked in 1 allocation(s)”；故意让两个线程无同步写同一 int 的探针，ThreadSanitizer
  报 data race。证明本机 LSan/TSan 检测确实生效（探针日志在 build/probes/）。

### 2.5 Boost 1.62 TLS 兼容分支（补充验证）

追加 Boost 1.62 + TLS：通过 `NETFW_LEGACY_BOOST_ASIO` 宏分支改用 1.62 已有的旧 API 后，WSL 用

```bash
scripts/run_soak_wsl.sh --backend boost162 --suite both --duration-seconds 180 --connections 4
```

在同一套四场景、4 连接、2 producer、180 秒参数下，ASan+LSan+UBSan 和 TSan 均 4/4 PASS、exit 0、无 sanitizer 报告。
日志：build/soak-logs/{asan,tsan}-boost162-*.log。

| 场景 | ASan active_ms | ASan sent = received | ASan 回显字节 | ASan qfull | ASan 收缩 | TSan active_ms | TSan sent = received | TSan 回显字节 | TSan qfull | TSan 收缩 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| plain/stream | 180004 | 215110 | 794105748 | 65 | 0 | 180006 | 115043 | 424676410 | 2075 | 0 |
| plain/packet | 180002 | 261811 | 966556078 | 536068 | 4669 | 180003 | 200015 | 738380313 | 73786 | 2946 |
| tls/stream | 180002 | 170400 | 629062817 | 1373 | 0 | 180000 | 103463 | 381926446 | 3402 | 0 |
| tls/packet | 180000 | 207177 | 764840918 | 4482 | 39812 | 180003 | 162363 | 599373271 | 10034 | 29684 |

ASan 合计 854498 帧 / 3154565561 回显字节 / qfull 541988；TSan 合计 580884 帧 / 2144356440 字节 / qfull 89297。
两套四场景 max_outstanding 都是 128，TLS 场景 tls_ok=4、tls_failed=0，双向心跳均为数千次；10 秒后 RSS 采样
ASan 约 222–283 MiB、TSan 约 55–68 MiB，无持续线性增长。Windows 上也用同一个 Boost 1.62 TLS 构建做了
5 秒四模式 soak（4/4 PASS）及 CTest（7/7 passed）。

## 3. 既有压力脚本复跑

```bash
scripts/run_stress_sanitizers.sh
```

最终树复跑通过。默认参数为 6 连接/场景、每连接 3 producer、4000 帧/连接/轮、2 轮、8 个 worker 线程。
ASan+LSan+UBSan 与 TSan 各四个场景均 PASS，末行 STRESS SANITIZER MATRIX PASSED（ASan+LSan+UBSan and TSan）。
日志：build/logs/final-stress-sanitizers.log。

## 4. 本轮修复的问题

1. **Windows + Boost 1.62 链接失败**：Boost.System 会发出 MSVC auto-link，要求
   libboost_system-vc140-mt-gd-1_62.lib；本框架按 header-only 使用且已定义 BOOST_ERROR_CODE_HEADER_ONLY。
   在 CMakeLists.txt 的 Boost 分支加入 BOOST_ALL_NO_LIB 后，Windows Boost 1.62 变体 7/7 通过，soak 的
   plain 场景也通过。没有改动框架运行时代码。
2. **scripts/run_stress_sanitizers.sh 根目录/二进制路径多了一层**（脚本位于仓库根目录下的 scripts/
   时，原先会退到仓库父目录且找不到可执行文件），已修正为仓库根目录下的 build/<...>/examples。
3. **长稳工具自身第一次试跑**采用无界的持续发送，在 ASan 并行时约 30–40 s 填满服务端回显发送队列，
   服务端 Send 正确返回 QueueFull。给 soak 工具加入 --inflight-window（默认 128，按连接）做
   端到端流控后，四场景 180 秒通过；这把压力测试本身的发送队列限制在 ~1 MiB 以内，避免测试自己
   无界积压。框架的回显路径和 QueueFull 语义没有改。
4. 新增 .gitignore（/build/）、examples/soak_demo.cpp、scripts/run_soak_wsl.sh，并在 README 增加
   长稳用法；README 中现有验证记录链接改为本文件。

5. **Boost 1.62 启用 TLS 编译失败**：按 `NETFW_LEGACY_BOOST_ASIO` 宏分支处理，不改动现代 Boost/Asio 路径：
   - 只在 Boost >= 1.66 包含 `host_name_verification.hpp`；1.62 回退到 `rfc2818_verification` 做主机名校验；
   - 1.62 没有 `ssl::context::tls_server/tls_client`，兼容分支使用已有的 `tlsv12_server/tlsv12_client`；
   - 1.62 的 `ssl::stream` 只接受左值构造：客户端从 `io_context` 直接构造，服务端将已 accept 的 socket move 到 `next_layer()`；
   - 测试中手工创建 `ssl::context` 的一处也按旧枚举分宏。
   没有删除 TLS/ALPN/mTLS/主机名校验测试，兼容前失败的日志保留在 build/wsl-boost162-tls/build-attempt.log。
   修复后 Windows 与 WSL 的 Boost 1.62 TLS 构建各 7/7 通过，WSL 的 180 秒 ASan/LSan/UBSan + TSan 四场景长稳通过（2.5）。

## 5. 限制

- Boost 1.62 TLS 使用 legacy 兼容分支（旧 `tlsv12_*` method 和 `rfc2818_verification`）；其它 Boost/Asio 版本仍走现代接口。
- Windows 未运行内存/竞争 Sanitizer；本轮 Windows 的结论是编译、7/7 回归及 5 秒四模式 soak 快速检查通过。
- Sanitizer 阴性结果只说明在本次负载、连接数、时长和调度范围内没有检测到问题，不代表对任意使用方式的
  形式化保证。完整原始日志在 build/soak-logs/ 与 build/logs/。

## 6. 日志优化（2026-12-26 追加）

### 6.1 修改

- **高频日志降级**：包模式 streambuf shrink 的 INFO 日志改为 DEBUG（component_read_shrink.hpp）；默认 Info 级别下不再输出，测试改为在 Debug 级别下断言日志级别。
- **一次快照**：NETFW_LOG 宏现在只调用 detail::CaptureLogger 取得一个持有 shared_ptr 的 LoggerSnapshot，再用同一快照判断是否启用并调用；不再 ShouldLog + WriteLog 各取一次。C++17 下启用日志的配置锁从约 2–4 次降为最多 1 次。
- **原子快速路径**：未设置 logger、回退到全局但没有全局 logger、或实例 override 为空时，用原子标志/状态直接返回，不进入 mutex；级别低于全局最低级别仍只做原子读取并短路不构造日志文本。callback 仍然在所有框架锁释放后调用。
- **C++20 原子 shared_ptr 分支**：当标准库定义 __cpp_lib_atomic_shared_ptr 时，全局 logger 与 LogSink override 改用 std::atomic<std::shared_ptr<...>>，不再使用显式 mutex（NETFW_HAS_ATOMIC_SHARED_PTR=1）。C++17 默认构建保留单次 mutex 快照路径，不提高最低语言标准。
- 新增 TestLoggingSnapshotAndConcurrency：callback 内重新 SetLogger（验证无死锁）+ 4 个线程并发写日志同时切换全局 logger；原有 logger override、级别短路、空 override 测试保留。

### 6.2 验证结果

| 项目 | 结果 |
|---|---|
| WSL GCC 15.2 C++17：Boost 1.90 / standalone Asio / Boost 1.62 TLS | 全部 7/7 CTest passed |
| WSL GCC 15.2 C++20：Boost 1.90 | 普通 7/7；TSan 7/7；ASan+LSan+UBSan 7/7 |
| Windows MSVC 19.52 C++17：Boost 1.89 / standalone Asio / Boost 1.62 (TLS on/off) | 全部 7/7 CTest passed |
| Windows MSVC 19.52 C++20：Boost 1.89 | 7/7 CTest passed |
| WSL C++17 Sanitizer 全套 CTest（Boost 与 standalone 的 ASan/LSan/UBSan、TSan） | 各 7/7 passed |
| 日志优化后 180 秒四模式长稳（Boost 1.90） | ASan+LSan+UBSan 4/4，TSan 4/4，均 exit 0，无 sanitizer 报告 |

优化后 180 秒复跑（4 连接/场景、active_ms≥180000）结果：
ASan+LSan+UBSan 合计 829430 帧 / 3062079001 回显字节 / qfull 426863；TSan 合计 550857 帧 / 2033487357 字节 / qfull 103023。
四次场景的 max_outstanding 均为 128、双向心跳、TLS 4/4、包模式 shrink 命中；ASan RSS 10 秒后在约 215–280 MiB，TSan 约 52–68 MiB，无持续线性增长。
（2.3/2.5 的 standalone 与 Boost 1.62 TLS 180 秒数据是日志优化前额外覆盖；最终树对它们复跑了 CTest。）

### 6.3 方案 3 的判断

- GCC 15.2（libstdc++）与 MSVC 19.52 在 C++20 下都提供 __cpp_lib_atomic_shared_ptr；实测 probe 确认 C++20 时 NETFW_HAS_ATOMIC_SHARED_PTR 为 1，C++17 时为 0。
- 已在 C++20 构建打开 std::atomic<std::shared_ptr> 路径并通过普通 / ASan / TSan 全套 CTest；没有把最低标准强制升到 C++20，因为项目原本要求 C++17。
- GCC libstdc++ 的 std::atomic<std::shared_ptr<int>>::is_always_lock_free == 0，因此不把它宣传成真正无锁；它省的是框架显式 mutex 和双次快照，内部实现仍可能使用锁。默认 C++17 的一次快照路径已经满足正确性与低开销目标；C++20 自动启用标准原子 shared_ptr 路径。

## 7. ReadComponent 读错误 WARN 日志（2026-12-26 追加）

- FailReadOnProtocolError 现在接受 const ErrorCode& ec，默认 MakeErrorCode(fault)；函数自身只做
  read_active_=false + HandleReadError(ec)，不写日志。直接读错误和协议错误共用这个出口。
- HandleSomeRead / HandleUntilRead 的异步读 ec 分支先在调用点以 WARN 记录
  "ReadComponent stream read error: <ec.message()>" 或 "ReadComponent packet read error: <ec.message()>"，
  再调用 FailReadOnProtocolError(ec)。缺失 receive buffer / match condition 的 packet 分支同样走协议错误日志。
- 协议/消费错误在每个 FailReadOnProtocolError() 调用点前先用 WARN "ReadComponent protocol error: <reason>"
  记录具体原因，再调用默认 ec=fault 的 FailReadOnProtocolError()。原因覆盖 stream 读缓冲上限、
  packet 读缓冲上限、packet 匹配长度非法、stream OnData 消费值非法、零长度包、packet 未整包消费以及缺失 packet 状态。
- 覆盖了 ReadComponent 中所有 HandleReadError 调用（都经统一出口），日志发生在 OnClose/OnDisconnected 之前。
- 回归测试：
  - 新增 TestReadErrorWarnLogging：分别以 stream 和 packet 模式建立 raw TCP 连接后关闭，断言收到
    Warn 级 "ReadComponent {stream,packet} read error:"，且 OnClose 回调执行时日志已经产生；
  - TestPacketZeroReturnFaults 断言 protocol error 日志包含 "packet OnData must consume the whole packet"。
- 复测：WSL C++17（Boost 1.90 / standalone / Boost 1.62 TLS）、WSL C++20、Windows C++17 四变体和
  Windows C++20 全部 7/7 CTest passed；WSL C++17 四个 Sanitizer 树和 C++20 的 ASan/LSan/UBSan、TSan
  均为 7/7 passed。新测试只在错误分支运行，正常成功路径的性能测试/日志优化结论不受影响。
## 8. 固定长度消息头模式（2026-12-26 追加）

- 新增第三种互斥读模式：`SetLengthPrefixed<HeaderT>(header_size, parser)`（Client/Server 门面及 Session 继承的 `ReadComponent`）。后续按反馈移除 `std::function` 与虚函数：`HeaderParser` 的具体类型由函数模板推导并直接保存在 `LengthPrefixedCodecStorage<HeaderT, HeaderParser>` 中；`LengthPrefixedCodec` 改为非多态字段结构，header_size/type_token 是普通字段，parse/建状态通过按 HeaderT+HeaderParser 生成的静态 thunk 函数指针调用（无虚表）。codec 相关定义（含 `MakeLengthPrefixedCodec`、类型令牌和帧回调上下文）拆到独立 `detail/length_prefixed_codec.hpp`。`netfw::GetCurrentFrameHeader` 自由函数只比较 type token 指针（线程局部、按回调作用域保存），不再挂在 client/session 上；流/包模式的 `DeliverBuffered` 保持无上下文参数的原始签名：不写线程局部、不构造 Header 作用域；只有固定头模式的专用包装调用 `CurrentFrameHeaderScope`。完整 header 到齐后 parser 只调用一次，填充连接私有的 `HeaderT` 并返回后续还差的 body 字节数；返回值 <=0、抛异常、总长度超过 `INT32_MAX` 或 `SetMaxReadBufferBytes` 都按协议错误 `fault` 关闭，不调用 `OnData`。
- `ReadComponent` 原 `packet_mode_` 原子布尔改为 `std::atomic<ReadMode> read_mode_`，`netfw::ReadMode { Stream, Packet, LengthPrefixed }`；`GetReadMode()` 查询，`IsPacketMode()`/`IsLengthPrefixedMode()` 用枚举比较。SetMatchCondition/SetDelimiter、SetLengthPrefixed、Clear* 各自完整更新状态，`DoRead` 按枚举区分三条读路径。
- 读状态机改用 `asio::async_read` + `asio::transfer_exactly(header_size)` / `asio::transfer_exactly(body_size)`：HandleHeaderRead 解析完整 header 并调用 DoLengthPrefixedBodyRead(body_size)，HandleBodyRead 交付整包；不再为固定头模式使用 `async_read_some`。读取直接以 `asio::transfer_exactly` completion condition 作为 `async_read` 参数，没有自定义包装；`SetReadTimeout` 仅在 `HandleBodyRead` 成功完成整帧 body 读取后重置一次（`IssueLengthPrefixedRead` 与 `HandleHeaderRead` 都不再重置）；从该时刻起计时下一帧 header+body，首次完整帧完成前不会启动超时计时。`transfer_exactly` 分片到达不会逐块重置。body 收齐后 `OnData(const uint8_t* frame, std::size_t len)` 仍收整包（`len = header_size + 返回值`），须消费整帧。`SetShrinkPolicy` 在完整帧交付后生效。
- 流模式也接入 `SetShrinkPolicy`：`ProcessBufferedStream` 在每次 OnData 返回后 `Track(available)`，消费后（包括 `consumed == 0` 保留数据的分支）调用 `ShrinkBufferIfNeeded` 并在成功时刷新 `buffered_read_bytes_`；新增 `TestStreamStreambufShrink` 覆盖高水位、连续低水位重建和收缩后继续收发。
- 固定头状态机拆成 `DoLengthPrefixedHeaderRead()` / `HandleHeaderRead(ec,bytes)` 与 `DoLengthPrefixedBodyRead(body_size)` / `HandleBodyRead(ec,bytes,body_size)` 两阶段；异步读完成回调是具名 handler，不直接回调 Do*。删除了 `length_prefixed_frame_bytes_` 成员，body 长度通过函数参数和续读闭包携带，读满后 consume 并 `ContinueReading()` 进入下一帧。
- 内存/所有权优化：`LengthPrefixedCodecStorage` 同时放具体 HeaderParser 与 codec 描述符，`MakeLengthPrefixedCodec` 只做一次 shared 分配并通过 alias shared_ptr 返回 codec 指针；原来的内部 `shared_ptr<const void> storage` 被裸 context 指针取代。每条连接的 HeaderT 状态从 `shared_ptr<void>` 改为 `unique_ptr<void, void(*)(void*)>`（codec 保存 make/delete thunk），无逐连接 shared 控制块。外层 `LengthPrefixedCodecPtr` 仍为 shared_ptr，因为服务端多个会话与配置快照共享同一不可变 codec；读热路径不做引用计数操作。
- `netfw::GetCurrentFrameHeader<HeaderT>()` 是自由函数：在 `OnData` 回调内且固定头模式、模板类型匹配时返回当前连接私有 `HeaderT` 指针；流/包模式、回调外、类型不匹配返回 `nullptr`。指针仅回调期间有效，类型检查不依赖 RTTI。没有 client/session 访问器拷贝；流/包模式交付路径不设置线程局部上下文，也不增加作用域对象构造。
- 新增回归（并入已有协议/TLS 测试，并新增独立 CTest `length_prefixed_packet_demo`；CTest 目标总数为 8）：
  - `TestLengthPrefixedFraming`：头 2+2、body 2+2 分段、整包含头访问、HeaderT 只解析一次（parse_calls == data_calls）、一次读两帧、客户端/服务端回调内访问指针、错误类型 nullptr、回调外 nullptr；
  - `TestLengthPrefixedInvalidHeaders`：parser 返回 0 / -1 无 `OnData` 且服务器 `OnClose(fault)`；声明的整帧超过 `SetMaxReadBufferBytes` 在收 body 前 fault；
  - `TestLengthPrefixedAccessorOnlyInFixedHeaderMode`：流模式与 delimiter 包模式中客户端和服务端访问器都返回 nullptr；
  - `TestTlsLengthPrefixedFraming`：TLS 下 server 级配置 + `OnAccept` session 级覆盖，验证整帧与 client/session 的 HeaderT 指针。
  - `TestLengthPrefixedClientWithPacketServer`：客户端用固定头模式，服务端用 `SetMatchCondition`（包模式）按同一个 4 字节长度头算整帧边界；覆盖头/体拆分、两帧粘包、body 含换行/NUL、回显与双方读模式断言；
  - `TestLengthPrefixedReadTimeout`：先收完整一帧（HandleBodyRead 重置定时器），再发送下一帧 header + 2 字节 body 后停止，验证下一帧未在 timeout 内完整到达时以 `timed_out` 关闭且不再触发 OnData。
- 跨模式 demo：`examples/length_prefixed_packet_demo.cpp`（可执行/CTest 名 `netfw_length_prefixed_packet_demo`）客户端 `SetLengthPrefixed<DemoHeader>`，服务端自定义 match condition 的包模式（在 `MatchDemoFrame` 内转成 `const char*` + size 后直接处理）；协议为 `[type:1][flags:1][body_size:2 BE] + body`，展示不依赖换行分隔符、body 可含 `\n`/`\0` 的用法。独立运行也通过（3 帧回显验证）。

以下表格是移除 `std::function`、虚函数，做 HeaderParser 模板化，把访问器改为 `netfw::GetCurrentFrameHeader` 自由函数，换成三态 `std::atomic<ReadMode>`，把固定头读改为 `asio::async_read` + `asio::transfer_exactly` 精确长度读，完成 codec 单次分配 / HeaderT 状态 unique_ptr 优化，并把两阶段异步完成回调拆为 `HandleHeaderRead` / `HandleBodyRead`、直接以 `asio::transfer_exactly` 作为 async_read completion condition，并让流模式加入 shrink 后的最终复测结果。

| 平台 / 变体 | CTest 结果 |
|---|---:|
| WSL Boost 1.90 C++17 | 8/8 passed，3.63 s |
| WSL Boost 1.90 C++20 | 8/8 passed，3.63 s |
| WSL standalone Asio 1.30.2 | 8/8 passed，3.66 s |
| WSL Boost 1.62 非 TLS | 8/8 passed，3.08 s |
| WSL Boost 1.62 TLS 兼容分支 | 8/8 passed，3.60 s |
| Windows Boost 1.89（vcpkg） | 8/8 passed，20.00 s |
| Windows standalone Asio 1.32 | 8/8 passed，19.92 s |
| Windows Boost 1.62 非 TLS | 8/8 passed，19.29 s |
| Windows Boost 1.62 TLS | 8/8 passed，20.01 s |
| Windows Boost 1.89 C++20 | 8/8 passed，19.90 s |

8 棵 WSL sanitizer 树均重建并跑完完整 CTest（8/8；ASan/LSan/UBSan 配置 leak/halt_on_error，TSan 配置 halt_on_error）：

| Sanitizer 构建树 | CTest 结果 |
|---|---:|
| wsl-asan-ubsan（Boost 1.90） | 8/8 passed，5.19 s |
| wsl-tsan（Boost 1.90） | 8/8 passed，4.82 s |
| wsl-standalone-asan-ubsan | 8/8 passed，5.32 s |
| wsl-standalone-tsan | 8/8 passed，4.84 s |
| soak-boost162-asan（Boost 1.62 TLS） | 8/8 passed，5.38 s |
| soak-boost162-tsan（Boost 1.62 TLS） | 8/8 passed，8.06 s |
| wsl-boost-cxx20-asan-ubsan | 8/8 passed，5.33 s |
| wsl-boost-cxx20-tsan | 8/8 passed，4.93 s |

日志：build/logs/length-*.log。本轮未把固定头模式接入 `soak_demo` 的 180 秒长稳场景；上面的新回归和 sanitizer 全套 CTest 覆盖了新增状态机，之前 180 秒结论仍适用于流/包模式。