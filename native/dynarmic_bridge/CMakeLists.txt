cmake_minimum_required(VERSION 3.20)
project(dh_dynarmic LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_POLICY_VERSION_MINIMUM 3.5 CACHE STRING "" FORCE)

include(FetchContent)

# Optional Dynarmic ARM64 JIT backend fetched only when explicitly building `dh_dynarmic`.
# Keep core Rust builds (`native/Cargo.toml`) 100% free of C++/CMake dependencies.
set(DYNARMIC_TESTS OFF CACHE BOOL "" FORCE)
set(DYNARMIC_EXAMPLES OFF CACHE BOOL "" FORCE)
set(DYNARMIC_FRONTENDS "A64" CACHE STRING "" FORCE)
set(DYNARMIC_WARNINGS_AS_ERRORS OFF CACHE BOOL "" FORCE)
if(NOT DEFINED DYNARMIC_USE_BUNDLED_EXTERNALS)
    set(DYNARMIC_USE_BUNDLED_EXTERNALS ON CACHE BOOL "" FORCE)
endif()

FetchContent_Declare(
    dynarmic
    GIT_REPOSITORY https://github.com/lioncash/dynarmic.git
    GIT_TAG a41c380246d3d9f9874f0f792d234dc0cc17c180
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(dynarmic)

add_library(dh_dynarmic SHARED
    src/dh_dynarmic.cpp
)

target_include_directories(dh_dynarmic PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(dh_dynarmic PRIVATE dynarmic)

if(WIN32)
    set_target_properties(dh_dynarmic PROPERTIES PREFIX "")
endif()
