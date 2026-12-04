#include <iostream>

#include "utils/logger.h"
#include "utils/colors.h"

using namespace utils::colors;
namespace utils::logger {
    
    void info(const std::string& msg) {
        std::cout << "info: " << msg << "\n";
    }

    void warn(const std::string& msg) {
        set_color(YELLOW);
        std::cout << "warning: " << msg << "\n";
        reset_color();
    }

    void error(const std::string& msg) {
        set_color(RED);
        std::cerr << "error: " << msg << "\n";
        reset_color();
    }

    [[noreturn]] void fatal(const std::string& msg) {
        error(msg);
        std::exit(1);
    }
    [[noreturn]] void crash(const std::string& msg){
        throw std::runtime_error(msg);
    }
}
