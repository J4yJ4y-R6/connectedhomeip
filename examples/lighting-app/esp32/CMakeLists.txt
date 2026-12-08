#
#    Copyright (c) 2021-2023 Project CHIP Authors
#    All rights reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License");
#    you may not use this file except in compliance with the License.
#    You may obtain a copy of the License at
#
#        http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS,
#    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#    See the License for the specific language governing permissions and
#    limitations under the License.

# The following lines of boilerplate have to be in your project's
# CMakeLists in this exact order for cmake to work correctly
cmake_minimum_required(VERSION 3.20)

set(PROJECT_VER "v1.0")
set(PROJECT_VER_NUMBER 1)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
include(${CMAKE_CURRENT_LIST_DIR}/third_party/connectedhomeip/examples/common/cmake/idf_flashing.cmake)

set(EXTRA_COMPONENT_DIRS
    "${CMAKE_CURRENT_LIST_DIR}/third_party/connectedhomeip/config/esp32/components"
    "${CMAKE_CURRENT_LIST_DIR}/third_party/connectedhomeip/examples/common"
    "${CMAKE_CURRENT_LIST_DIR}/third_party/connectedhomeip/examples/platform/esp32/led_widget"
    "${CMAKE_CURRENT_LIST_DIR}/../../../../measure-esp/components/measure_trigger"
)

if(${IDF_TARGET} STREQUAL "esp32")
    list(APPEND EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/third_party/connectedhomeip/examples/common/m5stack-tft/repo/components")
endif()


project(chip-lighting-app)

# WARNING: This is just an example for using key for decrypting the encrypted OTA image
# Please do not use it as is.
if(CONFIG_ENABLE_ENCRYPTED_OTA)
    target_add_binary_data(chip-lighting-app.elf "esp_image_encryption_key.pem" TEXT)
endif()

# C++17 is required for RPC build.
idf_build_set_property(CXX_COMPILE_OPTIONS "-std=gnu++17;-Os;-DCHIP_HAVE_CONFIG_H" APPEND)
idf_build_set_property(C_COMPILE_OPTIONS "-Os" APPEND)
# Enable post-quantum crypto path (ML-KEM KEM + ML-DSA signatures in CASE, default ML-KEM-512 / ML-DSA-44)
if(NOT DEFINED MATTERBENCH_PQC OR MATTERBENCH_PQC)
    idf_build_set_property(COMPILE_OPTIONS "-DCHIP_CRYPTO_PQC=1" APPEND)
else()
    idf_build_set_property(COMPILE_OPTIONS "-DCHIP_CRYPTO_PQC=0" APPEND)
endif()
# ML-DSA in CASE follows MATTERBENCH_PQC unless MATTERBENCH_PQC_DILITHIUM=0
if((NOT DEFINED MATTERBENCH_PQC OR MATTERBENCH_PQC) AND (NOT DEFINED MATTERBENCH_PQC_DILITHIUM OR MATTERBENCH_PQC_DILITHIUM))
    idf_build_set_property(COMPILE_OPTIONS "-DCHIP_CRYPTO_PQC_DILITHIUM=1" APPEND)
else()
    idf_build_set_property(COMPILE_OPTIONS "-DCHIP_CRYPTO_PQC_DILITHIUM=0" APPEND)
endif()

# PQC level (must match the chip component; set -DMATTERBENCH_PQC_KYBER_K=2|3|4, -DMATTERBENCH_PQC_DILITHIUM_MODE=2|3|5)
if(NOT DEFINED MATTERBENCH_PQC_KYBER_K)
    set(MATTERBENCH_PQC_KYBER_K 2)
endif()
if(NOT DEFINED MATTERBENCH_PQC_DILITHIUM_MODE)
    set(MATTERBENCH_PQC_DILITHIUM_MODE 2)
endif()
idf_build_set_property(COMPILE_OPTIONS "-DCHIP_PQC_KYBER_K=${MATTERBENCH_PQC_KYBER_K}" APPEND)
idf_build_set_property(COMPILE_OPTIONS "-DCHIP_PQC_DILITHIUM_MODE=${MATTERBENCH_PQC_DILITHIUM_MODE}" APPEND)

# CASE handshake benchmark instrumentation (off by default)
if(MATTERBENCH_CASE_INSTRUMENTATION)
    idf_build_set_property(COMPILE_OPTIONS "-DCHIP_CASE_BENCHMARK=1" APPEND)
else()
    idf_build_set_property(COMPILE_OPTIONS "-DCHIP_CASE_BENCHMARK=0" APPEND)
endif()
# For the C3, project_include.cmake sets -Wno-format, but does not clear various
# flags that depend on -Wformat
idf_build_set_property(COMPILE_OPTIONS "-Wno-format-nonliteral;-Wno-format-security" APPEND)

# -Wmaybe-uninitialized has too many false positives, including on std::optional
# and chip::Optional.  Make it nonfatal.
#
# See https://gcc.gnu.org/bugzilla/show_bug.cgi?id=80635
idf_build_set_property(COMPILE_OPTIONS "-Wno-error=maybe-uninitialized" APPEND)

# GCC 15 (ESP-IDF v6.0) is stricter about designated initializers that skip
# optional fields. Demote to warning until upstream fixes land.
idf_build_set_property(COMPILE_OPTIONS "-Wno-error=missing-field-initializers" APPEND)

#For the H2, -Werror=uninitialized will cause an error in "src/lib/support/LambdaBridge.h"
idf_build_set_property(COMPILE_OPTIONS "-Wno-error=uninitialized" APPEND)

flashing_script()

if(CONFIG_ENABLE_PW_RPC)
  include(third_party/connectedhomeip/third_party/pigweed/repo/pw_build/pigweed.cmake)
  include($ENV{PW_ROOT}/pw_assert/backend.cmake)
  include($ENV{PW_ROOT}/pw_log/backend.cmake)
  include($ENV{PW_ROOT}/pw_sys_io/backend.cmake)
  include($ENV{PW_ROOT}/pw_trace/backend.cmake)
  include($ENV{PW_ROOT}/pw_interrupt/backend.cmake)
  include($ENV{PW_ROOT}/pw_sync/backend.cmake)
  include($ENV{PW_ROOT}/third_party/freertos/backend.cmake)

  pw_set_module_config(pw_rpc_CONFIG pw_rpc.disable_global_mutex_config)

  pw_set_backend(pw_log pw_log_basic)
  pw_set_backend(pw_assert.check pw_assert_log.check_backend)
  pw_set_backend(pw_assert.assert pw_assert.assert_compatibility_backend)
  pw_set_backend(pw_sys_io pw_sys_io.esp32)
  pw_set_backend(pw_trace pw_trace_tokenized)
  pw_set_backend(pw_interrupt.context pw_interrupt_freertos.context)
  pw_set_backend(pw_sync.interrupt_spin_lock pw_sync.esp32_interrupt_spin_lock)
  pw_set_backend(pw_sync.mutex pw_sync.esp32)
  pw_set_backend(pw_third_party.freertos idf::freertos)

  add_subdirectory(third_party/connectedhomeip/third_party/pigweed/repo)
  add_subdirectory(third_party/connectedhomeip/third_party/nanopb/repo)
  add_subdirectory(third_party/connectedhomeip/examples/platform/esp32/pw_sys_io)
  add_subdirectory(third_party/connectedhomeip/examples/platform/esp32/pw_sync)
endif(CONFIG_ENABLE_PW_RPC)
