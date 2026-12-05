# netfw 验证记录（2026-12-26）

本轮按用户要求实际执行了 Windows 与 WSL 的编译/回归测试，并在 WSL 下测试内存泄漏和数据竞争。
覆盖 Plain TCP / TLS 两种传输，流模式 / 包模式两种读模式，以及 Boost.Asio 新版本、独立 Asio、Boost 1.62 老版本。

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

### 2.1 ASan + LSan + UBSan（Boost.Asio 1.90）

| 场景 | active_ms | sent = received | 回显字节 | QueueFull 重试 | 最大未完成帧 | 心跳 S2C / C2S | 包模式收缩 | RSS start/end/peak KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| plain/stream | 180002 | 167148 | 617049323 | 308 | 128 | 4292 / 2856 | 0 | 41152 / 190288 / 227756 |
| plain/packet | 180000 | 242838 | 896500257 | 268429 | 128 | 4250 / 2814 | 4173 | 41348 / 211840 / 271720 |
| tls/stream | 180000 | 142763 | 527001146 | 969 | 128 | 4293 / 2856 | 0 | 59380 / 202620 / 239268 |
| tls/packet | 180003 | 194392 | 717655511 | 2896 | 128 | 4272 / 2840 | 37462 | 59860 / 207860 / 246108 |

总计 747141 帧 / 2758206237 回显字节；四场景均 exit 0。日志在 build/soak-logs/asan-*.log，未见
AddressSanitizer、LeakSanitizer 或 UBSan 报告。

### 2.2 TSan（Boost.Asio 1.90）

| 场景 | active_ms | sent = received | 回显字节 | QueueFull 重试 | 最大未完成帧 | 心跳 S2C / C2S | 包模式收缩 | RSS start/end/peak KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| plain/stream | 180003 | 102563 | 378572558 | 1573 | 128 | 4295 / 2859 | 0 | 31620 / 52508 / 57072 |
| plain/packet | 180006 | 202224 | 746536470 | 36336 | 128 | 4243 / 2810 | 3009 | 31712 / 61464 / 61992 |
| tls/stream | 180000 | 89925 | 331939385 | 1592 | 128 | 4296 / 2859 | 0 | 46120 / 67044 / 67172 |
| tls/packet | 180000 | 160441 | 592295843 | 4066 | 128 | 4270 / 2837 | 29227 | 46276 / 69580 / 69580 |

总计 555153 帧 / 2049344256 回显字节；四场景均 exit 0。日志在 build/soak-logs/tsan-*.log，未见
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
  RSS 在约 220–272 MiB 区间波动（TSan 约 52–70 MiB），没有随测试时间持续线性增长；结束时 LSan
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
