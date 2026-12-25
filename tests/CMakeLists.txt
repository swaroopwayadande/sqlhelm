add_executable(test_core test_core.c)
target_include_directories(test_core PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../include)
target_compile_options(test_core PRIVATE -Wall -Wextra -Wno-deprecated-declarations)
target_compile_definitions(test_core PRIVATE SQLHELM_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(test_core PRIVATE sqlhelm_core)

add_test(NAME core_unit_and_integration COMMAND test_core)
set_tests_properties(core_unit_and_integration PROPERTIES TIMEOUT 60)
