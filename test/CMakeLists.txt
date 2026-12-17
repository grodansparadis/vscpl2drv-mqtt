# Tests for vscpl2drv-mqtt (Linux and macOS).
#
# test-driver loads the built driver with dlopen and checks the driver API.
# With a mosquitto broker program on the PATH it also starts a private
# broker and checks events and values both ways; without one that part is
# skipped.

if(WIN32)
    return()
endif()

add_executable(test-driver test-driver.cpp)
target_include_directories(test-driver PRIVATE
    ${VSCP_ROOT}/src/vscp/common
    ${VSCP_ROOT}/src/common
    ${MOSQUITTO_INCLUDE_DIR})
if(CJSON_INCLUDE_DIR)
    target_include_directories(test-driver PRIVATE ${CJSON_INCLUDE_DIR})
endif()
target_link_libraries(test-driver PRIVATE ${MOSQUITTO_LIBRARIES} Threads::Threads ${CMAKE_DL_LIBS})
add_dependencies(test-driver vscpl2drv-mqtt)

find_program(MOSQUITTO_BROKER mosquitto PATHS /usr/sbin /usr/local/sbin /opt/homebrew/sbin)
if(NOT MOSQUITTO_BROKER)
    set(MOSQUITTO_BROKER "")
endif()

add_test(NAME driver-api
         COMMAND test-driver $<TARGET_FILE:vscpl2drv-mqtt> "${MOSQUITTO_BROKER}")
set_tests_properties(driver-api PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)
