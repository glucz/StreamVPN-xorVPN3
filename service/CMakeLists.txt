cmake_minimum_required(VERSION 3.20)
project(streamvpn_tunnel CXX C)

# Embed the patched OpenVPN3 engine (Task 2). The engine's own helper module
# brings asio/lz4/fmt/openssl + the Windows link libs and compile defines.
# Toolchain: -DCMAKE_TOOLCHAIN_FILE=$VCPKG_ROOT/.../vcpkg.cmake -DVCPKG_TARGET_TRIPLET=x64-windows
set(CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../openvpn3")
include(${CORE_DIR}/cmake/findcoredeps.cmake)

find_package(jsoncpp CONFIG REQUIRED)

add_executable(streamvpn-tunnel
  src/main.cpp
  src/pipe_server.cpp
  src/audit_log.cpp
  src/profile_guard.cpp
  src/tunnel_session.cpp
  src/engine_bridge.cpp        # the single OpenVPN3 engine TU
  src/adapter_setup.cpp        # installer-only: TAP driver + adapter provisioning
  src/kill_switch.cpp          # 04-08: own dynamic WFP block (off unless the app asks)
  src/dns_direct.cpp           # 04-11: server lookup from the service while blocked
  src/version.rc
  # external-PKI helper (as ovpncli links it); harmless even though we refuse external PKI
  ${CORE_DIR}/openvpn/openssl/xkey/xkey_helper.c
  ${CORE_DIR}/openvpn/openssl/xkey/xkey_provider.c
)

target_include_directories(streamvpn-tunnel PRIVATE src ${CORE_DIR})

# Product version for the file properties (version.rc). build-installer.ps1 passes
# -DSTREAMVPN_VERSION from tools/versions.env (WINDOWS_APP_VERSION); dev builds say 0.0.0.
set(STREAMVPN_VERSION "0.0.0" CACHE STRING "Windows product version N.N.N")
if(NOT STREAMVPN_VERSION MATCHES "^([0-9]+)[.]([0-9]+)[.]([0-9]+)$")
  message(FATAL_ERROR "STREAMVPN_VERSION must be N.N.N, got '${STREAMVPN_VERSION}'")
endif()
set_source_files_properties(src/version.rc PROPERTIES COMPILE_DEFINITIONS
  "SVPN_VMAJ=${CMAKE_MATCH_1};SVPN_VMIN=${CMAKE_MATCH_2};SVPN_VPAT=${CMAKE_MATCH_3};SVPN_VSTR=\"${STREAMVPN_VERSION}\"")

# NOTE: do NOT define UNICODE/_UNICODE — the engine's Windows code mixes
# explicit ANSI/wide API calls and assumes the non-UNICODE TCHAR mapping
# (matches how ovpncli builds). Our own code calls the …W APIs explicitly.
target_compile_definitions(streamvpn-tunnel PRIVATE
  ENGINE_EMBEDDED ENABLE_EXTERNAL_PKI
  WIN32_LEAN_AND_MEAN NOMINMAX)

add_core_dependencies(streamvpn-tunnel)   # asio/lz4/fmt/ssl + Windows libs + defines
target_link_libraries(streamvpn-tunnel JsonCpp::JsonCpp setupapi newdev wintrust cfgmgr32 version
  fwpuclnt iphlpapi rpcrt4 ws2_32 bcrypt)

# 04-11: offline test of the DNS reply parser and name validation (no network,
# no elevation). Not installed. Run: build\<cfg>\dns_direct_test.exe
add_executable(dns_direct_test tests/dns_direct_test.cpp src/dns_direct.cpp src/kill_switch.cpp)
target_include_directories(dns_direct_test PRIVATE src)
target_compile_definitions(dns_direct_test PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(dns_direct_test fwpuclnt iphlpapi rpcrt4 ws2_32 bcrypt)

# TAP_WIN_COMPONENT_ID comes from the core (tap0901, community tap-windows6). The
# installer ships that driver and creates our own adapter (src/adapter_setup.cpp).
# Do not override it: the 04-03 dev override (tap_ovpnconnect) only worked where
# OpenVPN Connect happened to be installed.
