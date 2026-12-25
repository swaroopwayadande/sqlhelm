cmake_minimum_required(VERSION 3.16)
project(sqlhelm VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "Release" CACHE STRING "Build type" FORCE)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(GTK REQUIRED IMPORTED_TARGET gtk+-3.0)
pkg_check_modules(CURL REQUIRED IMPORTED_TARGET libcurl)
pkg_check_modules(LIBXML REQUIRED IMPORTED_TARGET libxml-2.0)
pkg_check_modules(JSON_GLIB REQUIRED IMPORTED_TARGET json-glib-1.0)
pkg_check_modules(GIO REQUIRED IMPORTED_TARGET gio-2.0)
find_package(Threads REQUIRED)

set(SQLHELM_CORE_SOURCES
    src/utils/encoding.c
    src/utils/file_utils.c
    src/utils/logger.c
    src/utils/validators.c
    src/core/command_builder.c
    src/core/config_manager.c
    src/core/html_parser.c
    src/core/http_client.c
    src/core/process_manager.c
    src/core/report_generator.c
    src/core/request_parser.c
    src/core/results_parser.c
    src/core/results_store.c
    src/core/scope_manager.c
    src/core/sqlmap_engine.c
    src/core/sqlmap_flags.c
    src/core/url_parser.c
)

add_library(sqlhelm_core STATIC ${SQLHELM_CORE_SOURCES})
target_include_directories(sqlhelm_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(sqlhelm_core PRIVATE -Wall -Wextra -Wno-deprecated-declarations)
target_link_libraries(sqlhelm_core PUBLIC
    PkgConfig::GTK
    PkgConfig::CURL
    PkgConfig::LIBXML
    PkgConfig::JSON_GLIB
    PkgConfig::GIO
    Threads::Threads
)
if(WIN32)
    target_link_libraries(sqlhelm_core PUBLIC ws2_32)
    target_compile_definitions(sqlhelm_core PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX)
endif()

set(SQLHELM_UI_SOURCES
    src/main.c
    src/application.c
    src/ui/widgets.c
    src/ui/main_window.c
    src/ui/dashboard_page.c
    src/ui/target_manager_page.c
    src/ui/request_analyzer_page.c
    src/ui/form_discovery_page.c
    src/ui/parameter_discovery_page.c
    src/ui/scan_config_page.c
    src/ui/tamper_manager_page.c
    src/ui/execution_view_page.c
    src/ui/results_view_page.c
    src/ui/reports_page.c
    src/ui/history_page.c
    src/ui/settings_page.c
    src/ui/encoding_toolkit.c
    src/ui/diff_dialog.c
)

add_executable(sqlhelm ${SQLHELM_UI_SOURCES})
target_include_directories(sqlhelm PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(sqlhelm PRIVATE -Wall -Wextra -Wno-deprecated-declarations)
target_link_libraries(sqlhelm PRIVATE sqlhelm_core)

if(WIN32)
    set_target_properties(sqlhelm PROPERTIES WIN32_EXECUTABLE TRUE)
endif()

# Install layout matches sqlhelm_resource_path(): <prefix>/bin/sqlhelm and
# <prefix>/share/sqlhelm/resources/styles.css.
include(GNUInstallDirs)
install(TARGETS sqlhelm RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES resources/styles.css DESTINATION ${CMAKE_INSTALL_DATADIR}/sqlhelm/resources)

if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt)
    enable_testing()
    add_subdirectory(tests)
endif()
