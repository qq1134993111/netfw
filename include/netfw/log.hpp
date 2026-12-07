// netfw/log.hpp - 日志系统（设计文档 1.3）
#pragma once

#include <atomic>
#include <functional>
#include <memory>
#include <sstream>
#include <stdint.h>
#include <string>

// 修复 P3-2：新增编译期开关，可彻底禁用日志
// 定义 NETFW_DISABLE_LOG 即可在编译期完全移除日志代码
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

    const char* log_level_name(LogLevel level);

    // 运行时日志级别（默认 Info）。设为 Off 后所有 NETFW_LOG 直接跳过：
    // 不格式化、不调用 logger、不写 stderr。编译期移除仍用 NETFW_DISABLE_LOG。
    void set_log_level(LogLevel level);
    LogLevel log_level();

    // 安装全局 logger。从不调用时，级别 >= INFO 的消息写入 stderr。
    // filename / func 指向调用点的编译期字符串字面量（仅在本次回调期间使用即可）；
    // line 是 NETFW_LOG 所在行号。
    void set_logger(std::function<void(LogLevel level, const std::string& msg,
                                       const char* filename, const char* func,
                                       uint32_t line)> logger);

    namespace detail {

    using logger_type = std::function<void(LogLevel, const std::string&,
                                           const char*, const char*, uint32_t)>;
    using logger_ptr = std::shared_ptr<const logger_type>;

    // NETFW_LOG 宏在调用点展开 __FILE__/__func__/__LINE__；用函数包一层，
    // 避免宏参数里的逗号被预处理器拆开。
    struct log_location {
        const char* file_;
        const char* function_;
        uint32_t line_;
    };
    inline log_location make_log_location(const char* file, const char* function,
                                          uint32_t line) {
        return log_location{file, function, line};
    }

    // 取本次日志要用的 logger 快照：先按全局日志级别过滤，Off 直接返回空；
    // 有自定义 logger 就用它，否则用默认 stderr logger。热路径只有一次原子读，
    // 没有 mutex。
    logger_ptr acquire_logger(LogLevel level);

    // 直接把位置三个参数透传给 logger；这里不持任何锁。
    void emit(const logger_ptr& logger, LogLevel level, log_location location,
              const std::string& msg);

    // 保留给外部直接调用；NETFW_LOG 宏走 acquire_logger/emit，只原子读一次。
    bool log_enabled(LogLevel level);
    void log(LogLevel level, const std::string& msg);
    void log(LogLevel level, log_location location, const std::string& msg);

    // NETFW_LOG 宏使用的每线程格式化缓冲区：宏在 `oss <<` 之后对参数列表
    // 做文本展开，因此 NETFW_LOG(Warn, "x=" << x) 这类 iostream 风格的
    // 链式调用能正确结合。
    struct log_builder {
        std::ostringstream oss_;
        template <typename T>
        log_builder& operator<<(const T& value) {
            oss_ << value;
            return *this;
        }
        std::string str() { return oss_.str(); }
    };

    inline log_builder& log_stream() {
        thread_local log_builder s_builder;
        // 修复 LOGIC-013：此前还调用 oss.clear()，它会清除 bad/eof/fail 位。
        // 若某次流格式化（如自定义 operator<< 抛异常或写失败）把流置为
        // fail 状态，后续所有 NETFW_LOG 会因 bad() 而静默丢弃且不再报错。
        // str("") 重置内容并清除 failbit 已足够。
        s_builder.oss_.str("");
        return s_builder;
    }

    } // namespace detail

    } // namespace netfw

    #define NETFW_LOG(level, ...)                                                     \
        do {                                                                          \
            const auto netfw_level_ = (level);                                         \
            auto netfw_logger_ = ::netfw::detail::acquire_logger(netfw_level_);        \
            if (netfw_logger_)                                                         \
                ::netfw::detail::emit(                                                \
                    netfw_logger_, netfw_level_,                                      \
                    ::netfw::detail::make_log_location(                                \
                        __FILE__, __func__, static_cast<uint32_t>(__LINE__)),          \
                    (::netfw::detail::log_stream() << __VA_ARGS__).str());             \
        } while (0)
#endif // NETFW_DISABLE_LOG
