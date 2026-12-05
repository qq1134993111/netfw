// netfw/log.cpp
#include "netfw/log.hpp"

#include <iostream>
#include <mutex>

namespace netfw {

const char* log_level_name(LogLevel level) {
    switch (level) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info:  return "INFO";
        case LogLevel::Warn:  return "WARN";
        case LogLevel::Error: return "ERROR";
    }
    return "?";
}

namespace {

std::mutex& logger_mutex() {
    static std::mutex m;
    return m;
}

std::function<void(LogLevel, const std::string&)>& logger_slot() {
    static std::function<void(LogLevel, const std::string&)> logger;
    return logger;
}

void default_logger(LogLevel level, const std::string& msg) {
    std::lock_guard<std::mutex> guard(logger_mutex());
    std::cerr << "[netfw][" << log_level_name(level) << "] " << msg << std::endl;
}

} // namespace

void set_logger(std::function<void(LogLevel level, const std::string& msg)> logger) {
    std::lock_guard<std::mutex> guard(logger_mutex());
    logger_slot() = std::move(logger);
}

namespace detail {

bool log_enabled(LogLevel level) {
    std::lock_guard<std::mutex> guard(logger_mutex());
    if (!logger_slot()) {
        // Default: emit INFO and above to stderr.
        return level >= LogLevel::Info;
    }
    return true;
}

void log(LogLevel level, const std::string& msg) {
    std::function<void(LogLevel, const std::string&)> fn;
    {
        std::lock_guard<std::mutex> guard(logger_mutex());
        fn = logger_slot();
    }
    if (fn) {
        fn(level, msg);
    } else {
        default_logger(level, msg);
    }
}

} // namespace detail

} // namespace netfw