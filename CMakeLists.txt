# CMakeLists.txt
#
# Build instructions for vscpl2drv-mqtt, the VSCP Level II MQTT driver.
#
# Copyright (C) 2000-2026 Åke Hedman and contributors, the VSCP Project
#
# SPDX-License-Identifier: MIT
#
# The VSCP sources and the header-only dependencies (nlohmann/json, spdlog,
# mustache) are downloaded with FetchContent (see cmake/vscp-sources.cmake).
# To build against a local vscp checkout, set
# -DFETCHCONTENT_SOURCE_DIR_VSCP_SOURCES="path".
#
# Linux:   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build
# macOS:   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
#            -DCMAKE_PREFIX_PATH="$(brew --prefix openssl@3);$(brew --prefix mosquitto)"
# Windows: cmake -S . -B build -A x64
#            -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%/scripts/buildsystems/vcpkg.cmake
#

cmake_minimum_required(VERSION 3.16)
project(vscpl2drv-mqtt LANGUAGES CXX C)
set(PACKAGE_AUTHOR "Ake Hedman, the VSCP Project")

# VSCP sources, nlohmann/json, spdlog and mustache
include(${CMAKE_SOURCE_DIR}/cmake/vscp-sources.cmake)

# The driver doesn't link vscp_util, so leave out vscphelper call tracing
add_definitions(-DVSCP_DISABLE_HELPER_LOGGING)

# Version from src/version.h (year.month.patch)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/version.h")
file(READ "${CMAKE_SOURCE_DIR}/src/version.h" VERSION_FILE_CONTENT)
string(REGEX MATCH "#define MAJOR_VERSION[ \t]+([0-9]+)" _ ${VERSION_FILE_CONTENT})
set(MAJOR_VERSION ${CMAKE_MATCH_1})
string(REGEX MATCH "#define MINOR_VERSION[ \t]+([0-9]+)" _ ${VERSION_FILE_CONTENT})
set(MINOR_VERSION ${CMAKE_MATCH_1})
string(REGEX MATCH "#define RELEASE_VERSION[ \t]+([0-9]+)" _ ${VERSION_FILE_CONTENT})
set(RELEASE_VERSION ${CMAKE_MATCH_1})
set(PATCH_VERSION ${RELEASE_VERSION})
set(APP_VERSION "${MAJOR_VERSION}.${MINOR_VERSION}.${PATCH_VERSION}")
message(STATUS "Version: ${APP_VERSION}")

set(APP_LOW_NAME "vscpl2drv-mqtt")
set(APP_NAME "VSCPL2DRV-MQTT")
set(APP_URL "https://github.com/grodansparadis/vscpl2drv-mqtt")

# Man page (Linux and macOS)
if(NOT WIN32)
    add_subdirectory(man)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Where the VSCP daemons look for Level II drivers
set(VSCP_LEVEL2_DRV_DIR /var/lib/vscp/drivers/level2/)

# On Linux the sample configuration and the man page go under /usr, where
# the packages of the VSCP daemons put theirs (the driver itself goes to
# /var/lib/vscp/drivers/level2)
if(UNIX AND NOT APPLE AND CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    set(CMAKE_INSTALL_PREFIX "/usr" CACHE PATH "Install prefix" FORCE)
endif()
include(GNUInstallDirs)

# Disable ABI warnings emitted by GCC when compiling nlohmann.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    add_compile_options(-Wno-psabi)
endif()

if(WIN32)
    add_definitions(-D_CRT_SECURE_NO_WARNINGS)
    add_definitions(-D_WINSOCK_DEPRECATED_NO_WARNINGS)
    add_definitions(-DWIN32_LEAN_AND_MEAN)
    add_definitions(-DOPENSSL_API_1_1)
    add_definitions(-DWIN32)
endif()

#   ===========================  cpack  ===========================
if(EXISTS "${CMAKE_ROOT}/Modules/CPack.cmake")
    include(InstallRequiredSystemLibraries)

    set(CPACK_PACKAGE_DESCRIPTION "VSCP Level II driver for MQTT")
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
        "VSCP Level II driver that publishes VSCP events on an MQTT broker and turns MQTT messages into VSCP events")
    set(CPACK_PACKAGE_VENDOR "the VSCP Project")
    set(CPACK_PACKAGE_CONTACT "akhe@vscp.org")
    set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_SOURCE_DIR}/LICENSE")

    if(WIN32)
        set(CPACK_SET_DESTDIR OFF)
        set(CPACK_GENERATOR "NSIS" "ZIP")
    elseif(APPLE)
        set(CPACK_SET_DESTDIR ON)
        set(CPACK_GENERATOR "TGZ" "ZIP")
    else()
        set(CPACK_SET_DESTDIR ON)
        set(CPACK_GENERATOR "DEB" "RPM" "TGZ" "ZIP")
    endif()

    set(CPACK_PACKAGE_NAME ${APP_LOW_NAME})
    set(CPACK_PACKAGE_INSTALL_REGISTRY_KEY ${APP_NAME})
    set(CPACK_PACKAGE_VERSION_MAJOR "${MAJOR_VERSION}")
    set(CPACK_PACKAGE_VERSION_MINOR "${MINOR_VERSION}")
    set(CPACK_PACKAGE_VERSION_PATCH "${PATCH_VERSION}")
    # The platform is in the name: the packages of all platforms go into one release
    if(CMAKE_CROSSCOMPILING AND CMAKE_SYSTEM_PROCESSOR)
        set(_pkg_arch "${CMAKE_SYSTEM_PROCESSOR}")
    else()
        set(_pkg_arch "${CMAKE_HOST_SYSTEM_PROCESSOR}")
    endif()
    set(CPACK_PACKAGE_FILE_NAME "${APP_LOW_NAME}_${APP_VERSION}_${CMAKE_SYSTEM_NAME}-${_pkg_arch}")
    set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
    set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
    set(CPACK_SOURCE_PACKAGE_FILE_NAME "${APP_LOW_NAME}_${APP_VERSION}")

    set(CPACK_NSIS_HELP_LINK ${APP_URL})
    set(CPACK_NSIS_URL_INFO_ABOUT ${APP_URL})

    if(NOT WIN32)
        # A native build lets dpkg-shlibdeps work out the runtime libraries;
        # a cross build (Raspberry Pi) names them. Debian trixie renamed
        # OpenSSL's runtime package libssl3t64 (64-bit time_t), and on armhf
        # it does not stand in for libssl3, so use the name the build system
        # has installed for the target architecture.
        if(CMAKE_CROSSCOMPILING)
            set(VSCP_DEB_LIBSSL "libssl3")
            find_program(VSCP_DPKG_QUERY dpkg-query)
            if(VSCP_DPKG_QUERY AND CPACK_DEBIAN_PACKAGE_ARCHITECTURE)
                execute_process(
                    COMMAND ${VSCP_DPKG_QUERY} -W "-f=\${Status}" libssl3t64:${CPACK_DEBIAN_PACKAGE_ARCHITECTURE}
                    OUTPUT_VARIABLE _ssl_t64_status ERROR_QUIET)
                if(_ssl_t64_status MATCHES "install ok installed")
                    set(VSCP_DEB_LIBSSL "libssl3t64")
                endif()
            endif()
            message(STATUS "Debian package depends on ${VSCP_DEB_LIBSSL}")
            set(CPACK_DEBIAN_PACKAGE_DEPENDS "libc6, libstdc++6, ${VSCP_DEB_LIBSSL}, libmosquitto1")
        else()
            set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
        endif()
        set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
        set(CPACK_DEBIAN_PACKAGE_SECTION "net")
        set(CPACK_RPM_PACKAGE_LICENSE "MIT")
        # Folders the package shares with the VSCP daemons
        set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION
            /var /var/lib /var/lib/vscp /var/lib/vscp/drivers /var/lib/vscp/drivers/level2
            /usr/share/man /usr/share/man/man1)
    endif()

    configure_file(
        ${PROJECT_SOURCE_DIR}/resources/nsis/NSIS.definitions.nsh.in
        ${CMAKE_CURRENT_BINARY_DIR}/resources/nsis/NSIS.definitions.nsh
    )

    include(CPack)
endif()

# --- Libraries ---

# CMake's own FindEXPAT (EXPAT::EXPAT), before vscp's modules are added
find_package(EXPAT REQUIRED)

# FindMosquitto
list(APPEND CMAKE_MODULE_PATH "${VSCP_ROOT}/cmake/modules")

if(WIN32)
    find_package(PThreads4W CONFIG QUIET)
    if(NOT TARGET PThreads4W::PThreads4W_CXXEXC)
        find_package(pthreads REQUIRED)
    endif()
else()
    set(THREADS_PREFER_PTHREAD_FLAG ON)
    find_package(Threads REQUIRED)
endif()

find_package(OpenSSL REQUIRED)
find_package(Mosquitto REQUIRED)

# Newer libmosquitto headers include cjson/cJSON.h, which Homebrew keeps
# outside the compiler search path
find_path(CJSON_INCLUDE_DIR cjson/cJSON.h HINTS /opt/homebrew/include /usr/local/include)

set(VSCP_SOURCES
    ${VSCP_ROOT}/src/vscp/common/vscp-client-base.cpp
    ${VSCP_ROOT}/src/vscp/common/vscp-client-mqtt.cpp
    ${VSCP_ROOT}/src/vscp/common/guid.cpp
    ${VSCP_ROOT}/src/vscp/common/vscphelper.cpp
    ${VSCP_ROOT}/src/vscp/common/vscpdatetime.cpp
    ${VSCP_ROOT}/src/common/vscphelper-common.cpp
    ${VSCP_ROOT}/src/common/crc.c
    ${VSCP_ROOT}/src/common/crc8.c
    ${VSCP_ROOT}/src/common/vscp-aes.c
    ${VSCP_ROOT}/src/common/vscpbase64.c
    ${VSCP_ROOT}/src/common/vscpmd5.c
)

add_library(vscpl2drv-mqtt SHARED
    ${CMAKE_SOURCE_DIR}/src/vscpl2drv-mqtt.cpp
    ${CMAKE_SOURCE_DIR}/src/mqttobj.cpp
    ${VSCP_SOURCES}
)

if(WIN32)
    # The VSCP sources include pch.h on Windows
    target_sources(vscpl2drv-mqtt PRIVATE ${CMAKE_SOURCE_DIR}/src/pch.cpp)
    set_target_properties(vscpl2drv-mqtt PROPERTIES PREFIX "")
endif()

target_include_directories(vscpl2drv-mqtt PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${VSCP_ROOT}/src/vscp/common
    ${VSCP_ROOT}/src/common
    ${VSCP_NLOHMANN_INCLUDE_DIR}
    ${VSCP_SPDLOG_INCLUDE_DIR}
    ${VSCP_MUSTACHE_INCLUDE_DIR}
    ${MOSQUITTO_INCLUDE_DIR}
    ${OPENSSL_INCLUDE_DIR}
)
if(CJSON_INCLUDE_DIR)
    target_include_directories(vscpl2drv-mqtt PRIVATE ${CJSON_INCLUDE_DIR})
endif()
if(WIN32)
    target_include_directories(vscpl2drv-mqtt PRIVATE
        ${VSCP_ROOT}/src/common/windows
        ${VSCP_ROOT}/src/vscp/common/win32helpers)
endif()

# The driver is loaded by vscp-tcpip-daemon and vscp-mqtt-daemon, which have
# their own spdlog, fmt, json, mosquitto client and vscp helper code. Keep
# everything but the driver API private, so the driver uses its own copies
# (and its own logger) and never replaces the daemon's.
if(NOT WIN32)
    set_target_properties(vscpl2drv-mqtt PROPERTIES
        C_VISIBILITY_PRESET hidden
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        # Function-local statics in headers (the spdlog registry) are
        # otherwise "unique" symbols that the dynamic linker merges across
        # all loaded objects, whatever their visibility
        target_compile_options(vscpl2drv-mqtt PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-fno-gnu-unique>)
    endif()
    if(NOT APPLE)
        target_link_options(vscpl2drv-mqtt PRIVATE
            "LINKER:--version-script=${CMAKE_SOURCE_DIR}/cmake/driver-exports.map"
            "LINKER:-Bsymbolic"
            # A symbol the driver needs and nothing provides fails the link,
            # not the daemon when it loads the driver
            "LINKER:--no-undefined")
        set_property(TARGET vscpl2drv-mqtt APPEND PROPERTY
            LINK_DEPENDS "${CMAKE_SOURCE_DIR}/cmake/driver-exports.map")
    endif()
endif()

target_link_libraries(vscpl2drv-mqtt PRIVATE
    ${MOSQUITTO_LIBRARIES}
    OpenSSL::SSL
    OpenSSL::Crypto
    EXPAT::EXPAT
)
if(WIN32)
    if(TARGET PThreads4W::PThreads4W_CXXEXC)
        target_link_libraries(vscpl2drv-mqtt PRIVATE PThreads4W::PThreads4W_CXXEXC)
    else()
        target_link_libraries(vscpl2drv-mqtt PRIVATE ${PTHREADS_LIBRARIES})
    endif()
    target_link_libraries(vscpl2drv-mqtt PRIVATE ws2_32 iphlpapi)
elseif(APPLE)
    target_link_libraries(vscpl2drv-mqtt PRIVATE Threads::Threads)
else()
    target_link_libraries(vscpl2drv-mqtt PRIVATE Threads::Threads m dl)
endif()

# --- Tests ---
include(CTest)
if(BUILD_TESTING)
    add_subdirectory(test)
endif()

# --- Install ---
if(WIN32)
    install(TARGETS vscpl2drv-mqtt RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    # The DLLs vcpkg copied next to the driver (mosquitto, OpenSSL, pthreads)
    install(DIRECTORY "${PROJECT_BINARY_DIR}/$<CONFIG>/" DESTINATION ${CMAKE_INSTALL_BINDIR}
            FILES_MATCHING PATTERN "*.dll" PATTERN "vscpl2drv-mqtt.dll" EXCLUDE)
    install(FILES "${CMAKE_SOURCE_DIR}/LICENSE" "${CMAKE_SOURCE_DIR}/README.md" DESTINATION .)
    install(FILES "${CMAKE_SOURCE_DIR}/resources/linux/mqtt.json" DESTINATION config)
else()
    install(TARGETS vscpl2drv-mqtt LIBRARY DESTINATION ${VSCP_LEVEL2_DRV_DIR})
    install(FILES "${CMAKE_SOURCE_DIR}/resources/linux/mqtt.json"
            DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/vscpl2drv-mqtt/")
endif()
