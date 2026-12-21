cmake_minimum_required(VERSION 3.16)
project(winpeek VERSION 1.0.0 LANGUAGES CXX)

add_executable(winpeek src/main.cpp)
target_compile_features(winpeek PRIVATE cxx_std_17)
