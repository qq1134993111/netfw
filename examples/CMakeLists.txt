add_executable(netfw_stress_demo stress_demo.cpp)
target_link_libraries(netfw_stress_demo PRIVATE netfw::netfw)
target_compile_definitions(netfw_stress_demo PRIVATE
    NETFW_STRESS_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../tests/certs")
netfw_stage_windows_runtime(netfw_stress_demo)

add_executable(netfw_soak_demo soak_demo.cpp)
target_link_libraries(netfw_soak_demo PRIVATE netfw::netfw)
target_compile_definitions(netfw_soak_demo PRIVATE
    NETFW_SOAK_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../tests/certs")
netfw_stage_windows_runtime(netfw_soak_demo)

if(NETFW_BUILD_TESTS)
    add_test(NAME stress_demo COMMAND netfw_stress_demo
        --connections 4
        --messages 500
        --producers 2
        --threads 6
        --rounds 1
        --heartbeat-ms 25
        --timeout-ms 60000)
    netfw_configure_ctest_runtime(stress_demo 180)
endif()
