// netfw/log.hpp - logging system (design doc 1.3)
#pragma once

#include <functional>
#include <sstream>
#include <string>

namespace netfw {

// NOTE: enumerator names are PascalCase on purpose. The design doc used
// DEBUG/INFO/WARN/ERROR, but Windows headers define ERROR (wingdi.h) and
// Debug builds define DEBUG, which would break those identifiers.
enum class LogLevel { Debug, Info, Warn, Error };

const char* log_level_name(LogLevel level);

// Install a global logger. If never called, messages of level >= INFO are
// written to stderr.
void set_logger(std::function<void(LogLevel level, const std::string& msg)> logger);

namespace detail {

// True when a message of this level would actually be emitted (avoids
// formatting work when nobody is listening).
bool log_enabled(LogLevel level);

void log(LogLevel level, const std::string& msg);

// Per-thread formatting buffer used by the NETFW_LOG macro: the macro
// textually expands the argument list after `oss <<`, so iostream-style
// chains like NETFW_LOG(Warn, "x=" << x) associate correctly.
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
    builder.oss.str("");
    builder.oss.clear();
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