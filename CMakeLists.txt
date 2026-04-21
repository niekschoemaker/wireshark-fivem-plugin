# CMakeLists.txt – FiveM Wireshark Dissector Plugin
#
# Supports two build modes:
#
# 1) IN-TREE  – place this folder under <wireshark-src>/plugins/epan/fivem/
#    and add it to the parent CMakeLists.txt.  Wireshark's build system will
#    generate plugin.c and handle linking automatically.
#    Define FIVEM_PLUGIN_IN_TREE in the compile definitions.
#
# 2) STANDALONE – build outside the Wireshark source tree.
#    Requires:
#      -DWIRESHARK_SRC_DIR=<path-to-wireshark-source>
#      -DWIRESHARK_LIB_DIR=<path-to-wireshark-build-or-install>  (contains .lib/.dll)
#      -DGLIB2_INCLUDE_DIR=<path-to-glib-2.0-headers>
#      -DGLIB2_CONFIG_DIR=<path-to-glibconfig.h>
#
cmake_minimum_required(VERSION 3.16)
project(fivem_dissector VERSION 1.0.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ---- Mode detection ----
if(DEFINED BUILDING_IN_TREE)
    # ---------------------------------------------------------------
    # IN-TREE BUILD  (used when placed under wireshark/plugins/epan/)
    # ---------------------------------------------------------------
    include(WiresharkPlugin)

    set_module_info(fivem 1 0 0 0)

    set(DISSECTOR_SRC packet-fivem.cpp)

    set(PLUGIN_FILES
        plugin.c
        ${DISSECTOR_SRC}
    )

    set_source_files_properties(
        ${PLUGIN_FILES}
        PROPERTIES COMPILE_FLAGS "${WERROR_COMMON_FLAGS}"
    )

    register_plugin_files(plugin.c plugin ${DISSECTOR_SRC})

    add_plugin_library(fivem epan)

    target_compile_definitions(fivem PRIVATE FIVEM_PLUGIN_IN_TREE)

    target_link_libraries(fivem epan)

    install_plugin(fivem epan)

    file(GLOB DISSECTOR_HEADERS RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}" "*.h")
    CHECKAPI(
        NAME      fivem
        SWITCHES
        SOURCES   ${DISSECTOR_SRC} ${DISSECTOR_HEADERS}
    )

else()
    # ---------------------------------------------------------------
    # STANDALONE BUILD
    # ---------------------------------------------------------------

    # Required paths
    if(NOT DEFINED WIRESHARK_SRC_DIR)
        message(FATAL_ERROR "Set -DWIRESHARK_SRC_DIR=<path-to-wireshark-3.6.1-source>")
    endif()
    if(NOT DEFINED WIRESHARK_LIB_DIR)
        set(WIRESHARK_LIB_DIR "${WIRESHARK_SRC_DIR}/build/run/RelWithDebInfo"
            CACHE PATH "Directory containing libwireshark import libraries or DLLs")
    endif()
    if(NOT DEFINED GLIB2_INCLUDE_DIR)
        message(FATAL_ERROR "Set -DGLIB2_INCLUDE_DIR=<path-to-glib-2.0-include>")
    endif()
    if(NOT DEFINED GLIB2_CONFIG_DIR)
        set(GLIB2_CONFIG_DIR "${GLIB2_INCLUDE_DIR}" CACHE PATH "Directory containing glibconfig.h")
    endif()

    # Create a minimal config.h that satisfies Wireshark headers
    set(WS_CONFIG_H "${CMAKE_BINARY_DIR}/config.h")
    file(WRITE "${WS_CONFIG_H}"
        "#ifndef __CONFIG_H__\n"
        "#define __CONFIG_H__\n"
        "#define VERSION_MAJOR 3\n"
        "#define VERSION_MINOR 6\n"
        "#define VERSION_MICRO 1\n"
        "#define VERSION \"3.6.1\"\n"
        "#define PLUGIN_PATH_ID \"3.6\"\n"
        "#define WS_MSVC_NORETURN\n"
        "#endif\n"
    )

    add_library(fivem MODULE packet-fivem.cpp)

    target_include_directories(fivem PRIVATE
        "${CMAKE_BINARY_DIR}"              # config.h
        "${WIRESHARK_SRC_DIR}"             # Wireshark headers (epan/, wsutil/, etc.)
        "${GLIB2_INCLUDE_DIR}"             # glib.h
        "${GLIB2_CONFIG_DIR}"              # glibconfig.h
    )

    # Link against Wireshark DLLs / import libs
    find_library(LIBWIRESHARK_LIB
        NAMES wireshark libwireshark
        PATHS "${WIRESHARK_LIB_DIR}" "${WIRESHARK_LIB_DIR}/.."
        NO_DEFAULT_PATH
    )
    find_library(LIBWSUTIL_LIB
        NAMES wsutil libwsutil
        PATHS "${WIRESHARK_LIB_DIR}" "${WIRESHARK_LIB_DIR}/.."
        NO_DEFAULT_PATH
    )
    find_library(GLIB2_LIB
        NAMES glib-2.0 glib-2.0-0
        PATHS "${WIRESHARK_LIB_DIR}" "${WIRESHARK_LIB_DIR}/.."
        NO_DEFAULT_PATH
    )

    if(LIBWIRESHARK_LIB)
        target_link_libraries(fivem PRIVATE "${LIBWIRESHARK_LIB}")
    else()
        message(WARNING "libwireshark not found – linking may fail")
    endif()
    if(LIBWSUTIL_LIB)
        target_link_libraries(fivem PRIVATE "${LIBWSUTIL_LIB}")
    endif()
    if(GLIB2_LIB)
        target_link_libraries(fivem PRIVATE "${GLIB2_LIB}")
    endif()

    set_target_properties(fivem PROPERTIES
        PREFIX ""
        OUTPUT_NAME "fivem"
        SUFFIX ".dll"
    )

    # Install to Wireshark's personal plugin directory
    install(TARGETS fivem
        LIBRARY DESTINATION "$ENV{APPDATA}/Wireshark/plugins/3.6/epan"
        RUNTIME DESTINATION "$ENV{APPDATA}/Wireshark/plugins/3.6/epan"
    )
endif()
