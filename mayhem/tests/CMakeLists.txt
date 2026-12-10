# Builds upstream's own Catch2 test suite (test/CMakeLists.txt) against the Catch2 cached in the
# image, because upstream's ext/catch submodule is not in the checkout. Configured by mayhem/build.sh.
cmake_minimum_required(VERSION 3.16)
project(rapidcheck_mayhem_tests CXX)

set(RC_SRC "" CACHE PATH "rapidcheck source tree")
set(CATCH2_SRC "" CACHE PATH "Catch2 source tree")

add_library(Catch2 INTERFACE)
target_include_directories(Catch2 INTERFACE "${CATCH2_SRC}/single_include")
# Catch2 2.4.2 uses MINSIGSTKSZ as a constant, which glibc >= 2.34 no longer is.
target_compile_definitions(Catch2 INTERFACE CATCH_CONFIG_NO_POSIX_SIGNALS)
add_library(Catch2::Catch2 ALIAS Catch2)

# rapidcheck itself, with tests off so it does not look for ext/catch.
set(RC_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory("${RC_SRC}" rapidcheck)
add_subdirectory("${RC_SRC}/extras/catch" rapidcheck_catch)

enable_testing()
add_subdirectory("${RC_SRC}/test" test)
