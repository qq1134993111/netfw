// netfw/log.hpp - 日志系统（设计文档 1.3）
#pragma once

#include <functional>
#include <sstream>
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
    enum class LogLevel { Debug, Info, Warn, Error };

    const char* log_level_name(LogLevel level);

    // 安装全局 logger。从不调用时，级别 >= INFO 的消息写入 stderr。
    void set_logger(std::function<void(LogLevel level, const std::string& msg)> logger);

    namespace detail {

    // 该级别的消息实际会被输出时返回 true（没人监听时避免格式化开销）。
    bool log_enabled(LogLevel level);

    void log(LogLevel level, const std::string& msg);

    // NETFW_LOG 宏使用的每线程格式化缓冲区：宏在 `oss <<` 之后对参数列表
    // 做文本展开，因此 NETFW_LOG(Warn, "x=" << x) 这类 iostream 风格的
    // 链式调用能正确结合。
    struct log_builder {
        std::ostringstream oss;
        template <typename T>
        log_builder& operator<<(const T& value) {
            oss << value;
            return *this;
        }
        std::string str() { return oss.str(); }
    };

    inline log_builder& log_stream() {
        thread_local log_builder builder;
        // 修复 LOGIC-013：此前还调用 oss.clear()，它会清除 bad/eof/fail 位。
        // 若某次流格式化（如自定义 operator<< 抛异常或写失败）把流置为
        // fail 状态，后续所有 NETFW_LOG 会因 bad() 而静默丢弃且不再报错。
        // str("") 重置内容并清除 failbit 已足够。
        builder.oss.str("");
        return builder;
    }

    } // namespace detail

    } // namespace netfw

    #define NETFW_LOG(level, ...)                                                     \
        do {                                                                          \
            if (::netfw::detail::log_enabled(level))                                  \
                ::netfw::detail::log((level),                                         \
                    (::netfw::detail::log_stream() << __VA_ARGS__).str());            \
        } while (0)
#endif // NETFW_DISABLE_LOG