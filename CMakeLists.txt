cmake_minimum_required(VERSION 3.16)
project(sigscan VERSION 0.9.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(SS_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
add_compile_options(-Wall -Wextra -Wpedantic -Wshadow)
if(SS_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(Threads REQUIRED)

add_library(sscore src/aho_corasick.cpp src/rules.cpp src/scanner.cpp)
target_include_directories(sscore PUBLIC include)
target_link_libraries(sscore PUBLIC Threads::Threads)

add_executable(sigscan src/main.cpp)
target_link_libraries(sigscan PRIVATE sscore)

enable_testing()
add_executable(ss_tests tests/test_main.cpp)
target_link_libraries(ss_tests PRIVATE sscore)
add_test(NAME unit COMMAND ss_tests WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

install(TARGETS sigscan RUNTIME DESTINATION bin)
install(DIRECTORY rules/ DESTINATION share/sigscan/rules)
