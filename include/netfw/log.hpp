// netfw/log.hpp - 日志系统（设计文档 1.3）
#pragma once

#include <atomic>
#include <functional>
#include <memory>
#include <sstream>
#include <stdint.h>
#include <string>

// 定义 NETFW_DISABLE_LOG 可在编译期完全移除日志代码（宏展开为空）。
#ifdef NETFW_DISABLE_LOG
#define NETFW_LOG(level, ...) ((void)0)
#else
    namespace netfw {

    // 注意：枚举名有意采用 PascalCase。设计文档用的是 DEBUG/INFO/WARN/ERROR，
    // 但 Windows 头文件定义了 ERROR（wingdi.h），Debug 构建定义了 DEBUG，
    // 会破坏这些标识符。
    // Off 追加在最后，保持 Debug/Info/Warn/Error 原有数值不变。
    // Off 会关闭所有日志；其余值表示最低输出级别（默认 Info）。
    enum class LogLevel { Debug, Info, Warn, Error, Off };

    const char* LogLevelName(LogLevel level);

    // 运行时日志级别（默认 Info）。设为 Off 后所有 NETFW_LOG 直接跳过：
    // 不格式化、不调用 logger、不写 stderr。编译期移除仍用 NETFW_DISABLE_LOG。
    void SetLogLevel(LogLevel level);
    LogLevel GetLogLevel();

    // 安装全局 logger。从不调用时，级别 >= INFO 的消息写入 stderr。
    // filename / func 指向调用点的编译期字符串字面量（仅在本次回调期间使用即可）；
    // line 是 NETFW_LOG 所在行号。
    void SetLogger(std::function<void(LogLevel level, const std::string& msg,
                                       const char* filename, const char* func,
                                       uint32_t line)> logger);

    namespace detail {

    using logger_type = std::function<void(LogLevel, const std::string&,
                                           const char*, const char*, uint32_t)>;
    using logger_ptr = std::shared_ptr<const logger_type>;

    // NETFW_LOG 宏在调用点展开 __FILE__/__func__/__LINE__；用函数包一层，
    // 避免宏参数里的逗号被预处理器拆开。
    struct LogLocation {
        const char* file_;
        const char* function_;
        uint32_t line_;
    };
    inline LogLocation MakeLogLocation(const char* file, const char* function,
                                          uint32_t line) {
        return LogLocation{file, function, line};
    }

    // 取本次日志要用的 logger 快照：先按全局日志级别过滤，Off 直接返回空；
    // 有自定义 logger 就用它，否则用默认 stderr logger。热路径只有一次原子读，
    // 没有 mutex。
    logger_ptr AcquireLogger(LogLevel level);

    // 直接把位置三个参数透传给 logger；这里不持任何锁。
    void Emit(const logger_ptr& logger, LogLevel level, LogLocation location,
              const std::string& msg);

    // 保留给外部直接调用；NETFW_LOG 宏走 AcquireLogger/Emit，只原子读一次。
    bool LogEnabled(LogLevel level);
    void Log(LogLevel level, const std::string& msg);
    void Log(LogLevel level, LogLocation location, const std::string& msg);

    // NETFW_LOG 宏使用的每线程格式化缓冲区：宏在 `oss <<` 之后对参数列表
    // 做文本展开，因此 NETFW_LOG(Warn, "x=" << x) 这类 iostream 风格的
    // 链式调用能正确结合。
    struct LogBuilder {
        std::ostringstream oss_;
        template <typename T>
        LogBuilder& operator<<(const T& value) {
            oss_ << value;
            return *this;
        }
        std::string Str() { return oss_.str(); }
    };

    inline LogBuilder& LogStream() {
        thread_local LogBuilder s_builder;
        // 只重置内容，不要用 oss.clear()（会连 badbit/failbit 一起清掉，
        // 掩盖一次格式化失败）。
        s_builder.oss_.str("");
        return s_builder;
    }

    } // namespace detail

    } // namespace netfw

    #define NETFW_LOG(level, ...)                                                     \
        do {                                                                          \
            const auto netfw_level_ = (level);                                         \
            auto netfw_logger_ = ::netfw::detail::AcquireLogger(netfw_level_);        \
            if (netfw_logger_)                                                         \
                ::netfw::detail::Emit(                                                \
                    netfw_logger_, netfw_level_,                                      \
                    ::netfw::detail::MakeLogLocation(                                \
                        __FILE__, __func__, static_cast<uint32_t>(__LINE__)),          \
                    (::netfw::detail::LogStream() << __VA_ARGS__).Str());             \
        } while (0)
#endif // NETFW_DISABLE_LOG
