#pragma once

#include <iostream>
#include <string>
#include <stdexcept>

#include "backend/mc.h"
#include "backend/targets.h"

namespace utils::options {

    using quant::codegen::mc::TargetArch;
    using quant::codegen::mc::TargetOS;

    struct Options {   
        std::string input_file;
        std::string output_file; 

        std::string target_name;
        TargetArch target_arch = TargetArch::X86_64;
        TargetOS target_os = TargetOS::Linux;
        const quant::codegen::Target* target = nullptr;

        bool has_output = false;
        bool debug = false;
    };

    enum class Flag {
        Debug
    };

    Options parse_args(int argc, char** argv);
}