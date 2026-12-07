// netfw/log.cpp - 日志系统实现
#include "netfw/log.hpp"

#include <iostream>
#include <mutex>
#include <utility>

namespace netfw {

const char* log_level_name(LogLevel level) {
    switch (level) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info:  return "INFO";
        case LogLevel::Warn:  return "WARN";
        case LogLevel::Error: return "ERROR";
        case LogLevel::Off:   return "OFF";
    }
    return "?";
}

namespace {

using logger_ptr = detail::logger_ptr;

std::atomic<int>& log_level_slot() {
    static std::atomic<int> s_level{static_cast<int>(LogLevel::Info)};
    return s_level;
}

// 项目按 C++17 构建：shared_ptr 的原子自由函数保证读写同一 slot 线程安全；
// 若升级到 C++20，可换成 std::atomic<std::shared_ptr<...>>。
logger_ptr& logger_slot() {
    static logger_ptr s_slot;
    return s_slot;
}

// 默认输出只取文件名，不打印完整路径。
const char* file_basename(const char* path) {
    if (!path || !*path)
        return "";
    const char* last = path;
    for (const char* p = path; *p; ++p) {
        if (*p == '/' || *p == '\\')
            last = p + 1;
    }
    return last;
}

// 唯一的加锁点：只有默认 stderr 输出需要串行化。自定义 logger 不经过这里。
const logger_ptr& default_logger() {
    static const logger_ptr s_logger = std::make_shared<const detail::logger_type>(
        [](LogLevel level, const std::string& msg, const char* filename,
           const char* func, uint32_t line) {
            static std::mutex s_stderr_mutex;
            std::lock_guard<std::mutex> guard(s_stderr_mutex);
            std::cerr << "[netfw][" << log_level_name(level) << "] "
                      << file_basename(filename) << ':' << line
                      << " (" << (func ? func : "") << "): " << msg << std::endl;
        });
    return s_logger;
}

} // namespace

void set_log_level(LogLevel level) {
    log_level_slot().store(static_cast<int>(level), std::memory_order_release);
}

LogLevel log_level() {
    return static_cast<LogLevel>(log_level_slot().load(std::memory_order_acquire));
}

void set_logger(std::function<void(LogLevel level, const std::string& msg,
                                   const char* filename, const char* func,
                                   uint32_t line)> logger) {
    logger_ptr value;
    if (logger)
        value = std::make_shared<const detail::logger_type>(std::move(logger));
    std::atomic_store_explicit(&logger_slot(), std::move(value),
                               std::memory_order_release);
    // 旧值由共享指针快照保活：正在输出的线程不会访问到已释放的 logger。
}

namespace detail {

logger_ptr acquire_logger(LogLevel level) {
    const LogLevel threshold = netfw::log_level();
    if (threshold == LogLevel::Off || level == LogLevel::Off ||
        level < threshold)
        return {};
    logger_ptr logger =
        std::atomic_load_explicit(&logger_slot(), std::memory_order_acquire);
    return logger ? logger : default_logger();
}

void emit(const logger_ptr& logger, LogLevel level, log_location location,
          const std::string& msg) {
    if (logger)
        (*logger)(level, msg, location.file_, location.function_, location.line_);
}

bool log_enabled(LogLevel level) {
    return static_cast<bool>(acquire_logger(level));
}

void log(LogLevel level, const std::string& msg) {
    log(level, log_location{nullptr, nullptr, 0}, msg);
}

void log(LogLevel level, log_location location, const std::string& msg) {
    logger_ptr logger = acquire_logger(level);
    emit(logger, level, location, msg);
}

} // namespace detail

} // namespace netfw
