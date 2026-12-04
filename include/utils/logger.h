#pragma once
#include <iostream>
#include <string_view>
#include <cstdlib>
#include <chrono>
#include <sstream>

namespace utils::logger{

    // system logs (WITHOUT location)
    void info(const std::string& msg);
    void warn(const std::string& msg);
    void error(const std::string& msg);

    [[noreturn]] void fatal(const std::string& msg);
    [[noreturn]] void crash(const std::string& msg);
}