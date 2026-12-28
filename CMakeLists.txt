# /*
# * Sly Technologies SDK - slypcap-examples build
# *
# * Copyright (c) 2026 Sly Technologies Inc
# * Author: Mark Bednarczyk
# *
# * SPDX-License-Identifier: Apache-2.0
# *
# * Licensed under the Apache License, Version 2.0 (the "License");
# * you may not use this file except in compliance with the License.
# * You may obtain a copy of the License at
# *
# *     http://www.apache.org/licenses/LICENSE-2.0
# *
# * Unless required by applicable law or agreed to in writing, software
# * distributed under the License is distributed on an "AS IS" BASIS,
# * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# * See the License for the specific language governing permissions and
# * limitations under the License.
# *
# * Overview
# * --------
# * Builds 14 paired C11 and C++20 example programs (28 executables) for
# * libslypcap against an installed Sly Techs SDK prefix and registers
# * each executable plus the repository file_rules check with CTest.
# *
# * Start here
# * ----------
# * c_ex801_hello_world           minimal offline capture and IPv4/TCP print (C)
# * cpp_ex801_hello_world         minimal offline capture and IPv4/TCP print (C++)
# *
# * See also
# * --------
# * README.md
# * ../slytechs-builds/cmake/SlyChecks.cmake
#  */

cmake_minimum_required(VERSION 3.25)
project(sly_netpcap_examples VERSION 0.2.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SLY_BUILD_TESTS "Register examples and file_rules with CTest" ON)
option(SLY_WERROR "Treat compiler warnings as errors" ON)
set(SLY_SANITIZE "" CACHE STRING "Comma-separated sanitizer list (e.g. address,undefined or thread)")
set(SLY_SANITIZERS "" CACHE STRING "Semicolon-separated sanitizer short names (asan;ubsan or tsan)")

if(NOT MSVC)
  add_compile_options(-Wall -Wextra)
  if(SLY_WERROR)
    add_compile_options(-Werror)
  endif()
endif()

if(UNIX)
  add_compile_definitions(_DEFAULT_SOURCE)
endif()

set(_san_list "")
if(SLY_SANITIZE)
  set(_san_list "${SLY_SANITIZE}")
elseif(SLY_SANITIZERS)
  set(_mapped "")
  foreach(_s IN LISTS SLY_SANITIZERS)
    if(_s STREQUAL "asan")
      list(APPEND _mapped "address")
    elseif(_s STREQUAL "ubsan")
      list(APPEND _mapped "undefined")
    elseif(_s STREQUAL "tsan")
      list(APPEND _mapped "thread")
    else()
      list(APPEND _mapped "${_s}")
    endif()
  endforeach()
  string(JOIN "," _san_list ${_mapped})
endif()
if(_san_list AND NOT MSVC)
  add_compile_options(-fsanitize=${_san_list} -fno-omit-frame-pointer)
  add_link_options(-fsanitize=${_san_list})
endif()

find_package(slypack-common CONFIG REQUIRED)
find_package(slypack-protocol-core CONFIG REQUIRED)
find_package(slypack-protocol-tcpip CONFIG REQUIRED)
find_package(slypack-protocol-infra CONFIG QUIET)
find_package(slypack-protocol-web CONFIG QUIET)
find_package(slypcap CONFIG REQUIRED)
find_package(Threads REQUIRED)

# libpcap headers and library for ex815_libpcap_interop (direct pcap_* calls).
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(PC_LIBPCAP QUIET libpcap)
endif()
find_path(SLY_PCAP_INCLUDE_DIR
    NAMES pcap/pcap.h pcap.h
    HINTS ${PC_LIBPCAP_INCLUDE_DIRS})
find_library(SLY_PCAP_LIBRARY
    NAMES pcap wpcap
    HINTS ${PC_LIBPCAP_LIBRARY_DIRS})
if(NOT SLY_PCAP_INCLUDE_DIR OR NOT SLY_PCAP_LIBRARY)
  message(FATAL_ERROR "libpcap development files not found (install libpcap-devel or the Npcap SDK)")
endif()
if(NOT TARGET sly_libpcap)
  add_library(sly_libpcap INTERFACE IMPORTED)
  set_target_properties(sly_libpcap PROPERTIES
      INTERFACE_INCLUDE_DIRECTORIES "${SLY_PCAP_INCLUDE_DIR}"
      INTERFACE_LINK_LIBRARIES "${SLY_PCAP_LIBRARY}")
endif()

# Collect library directories for BUILD_RPATH so executables run under CTest
# even when SDK packages are installed in separate prefixes.
set(_rpath_dirs "")
foreach(_tgt IN ITEMS
    sly::netpcap
    sly::protocol_core
    sly::protocol_tcpip
    sly::protocol_infra
    sly::protocol_web
    sly::common)
  if(TARGET ${_tgt})
    foreach(_prop IN ITEMS IMPORTED_LOCATION_RELEASE IMPORTED_LOCATION_DEBUG IMPORTED_LOCATION_RELWITHDEBINFO IMPORTED_LOCATION)
      get_target_property(_loc ${_tgt} ${_prop})
      if(_loc)
        get_filename_component(_dir "${_loc}" DIRECTORY)
        list(APPEND _rpath_dirs "${_dir}")
        break()
      endif()
    endforeach()
  endif()
endforeach()
list(REMOVE_DUPLICATES _rpath_dirs)
if(_rpath_dirs)
  set(CMAKE_BUILD_RPATH "${_rpath_dirs}")
endif()

set(_pack_targets sly::protocol_tcpip)
set(_pack_defs "")
if(TARGET sly::protocol_infra)
  list(APPEND _pack_targets sly::protocol_infra)
  list(APPEND _pack_defs SLY_HAVE_PROTOCOL_INFRA=1)
endif()
if(TARGET sly::protocol_web)
  list(APPEND _pack_targets sly::protocol_web)
  list(APPEND _pack_defs SLY_HAVE_PROTOCOL_WEB=1)
endif()

set(_examples
    ex801_hello_world
    ex802_interface_enumeration
    ex803_basic_live_capture
    ex804_live_capture_filter
    ex805_offline_file_reading
    ex806_protocol_dissection
    ex807_packet_counter
    ex810_selective_persistence
    ex811_burst_capture
    ex812_producer_consumer
    ex813_pcap_dumper
    ex814_tx_send_inject
    ex815_libpcap_interop
    ex816_platform_extensions)

if(SLY_BUILD_TESTS)
  enable_testing()
  set(_checks_script "${CMAKE_CURRENT_SOURCE_DIR}/../slytechs-builds/cmake/SlyChecks.cmake")
  if(EXISTS "${_checks_script}")
    add_test(NAME file_rules
        COMMAND ${CMAKE_COMMAND}
            -DCHECK_ROOT=${CMAKE_CURRENT_SOURCE_DIR}
            -P "${_checks_script}")
  endif()
endif()

function(sly_add_netpcap_example target source)
  add_executable(${target} "${source}")
  if(target MATCHES "^cpp_")
    target_include_directories(${target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/cpp")
  else()
    target_include_directories(${target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/c")
  endif()
  target_link_libraries(${target} PRIVATE
      sly::netpcap
      sly::protocol_core
      sly::common
      Threads::Threads)
  if(UNIX AND NOT APPLE)
    target_link_options(${target} PRIVATE LINKER:--disable-new-dtags)
    target_link_libraries(${target} PRIVATE
              ${_pack_targets}
        )
  else()
    target_link_libraries(${target} PRIVATE ${_pack_targets})
  endif()
  if(_pack_defs)
    target_compile_definitions(${target} PRIVATE ${_pack_defs})
  endif()
  if(target MATCHES "ex815_libpcap_interop")
    target_link_libraries(${target} PRIVATE sly_libpcap)
  endif()
  if(SLY_BUILD_TESTS)
    add_test(NAME ${target} COMMAND ${target})
    set_tests_properties(${target} PROPERTIES TIMEOUT 60)
  endif()
endfunction()

foreach(_ex IN LISTS _examples)
  sly_add_netpcap_example("c_${_ex}" "c/${_ex}.c")
  sly_add_netpcap_example("cpp_${_ex}" "cpp/${_ex}.cpp")
endforeach()
