add_executable(crypto_tests crypto.cpp)
target_link_libraries(crypto_tests PRIVATE crypto)
foreach(test rc6 twofish primitives file invalid)
    add_test(NAME ${test} COMMAND crypto_tests ${test})
endforeach()
add_test(NAME https_integration COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/https.sh"
    "$<TARGET_FILE:server>" "$<TARGET_FILE:client>" "${PROJECT_SOURCE_DIR}")
set_tests_properties(https_integration PROPERTIES TIMEOUT 90)
