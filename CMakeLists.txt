cmake_minimum_required(VERSION 3.21)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if (NOT CURRENT_CPM_VERSION)
    include(cmake/get_cpm.cmake)
endif()

project(xtls)
option(XTLS_ENABLE_OPENSSL "Enable OpenSSL backend implementation" OFF)
option(XTLS_ENABLE_WOLFSSL "Enable wolfSSL backend implementation" OFF)
option(XTLS_ENABLE_MBEDTLS "Enable mbedTLS backend implementation" OFF)
option(XTLS_ENABLE_SOCKET "Enable object oriented socket API" OFF)
option(XTLS_ENABLE_ARC_SOCKET "Enable async socket API" OFF)
option(XTLS_BUILD_EXAMPLES "Build examples" OFF)

if (XTLS_ENABLE_ARC_SOCKET)
    set(XTLS_ENABLE_SOCKET ON)
endif()

file(GLOB SOURCES CONFIGURE_DEPENDS "src/*.cpp")
add_library(xtls STATIC ${SOURCES})
target_include_directories(xtls PUBLIC "include")

if (WIN32)
    target_compile_definitions(xtls PUBLIC NOMINMAX=1)
endif()

# Link TLS backends for their impls
if (XTLS_ENABLE_OPENSSL)
    message(STATUS "xtls: Enabling OpenSSL backend")
    if (NOT TARGET OpenSSL::SSL)
        find_package(OpenSSL REQUIRED)
    endif()

    target_include_directories(xtls PUBLIC ${OPENSSL_INCLUDE_DIR})
    target_compile_definitions(xtls PUBLIC XTLS_ENABLE_OPENSSL)
    target_sources(xtls PRIVATE "src/impl/openssl.cpp")
    target_link_libraries(xtls PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()
if (XTLS_ENABLE_WOLFSSL)
    message(STATUS "xtls: Enabling wolfSSL backend")
    if (NOT TARGET wolfssl::wolfssl)
        find_package(wolfssl REQUIRED)
    endif()

    target_include_directories(xtls PUBLIC ${WOLFSSL_INCLUDE_DIR})
    target_compile_definitions(xtls PUBLIC XTLS_ENABLE_WOLFSSL)
    target_sources(xtls PRIVATE "src/impl/wolfssl.cpp")
    target_link_libraries(xtls PUBLIC wolfssl::wolfssl)
endif()
if (XTLS_ENABLE_MBEDTLS)
    message(STATUS "xtls: Enabling mbedTLS backend")
    if (NOT TARGET MbedTLS::mbedtls)
        # workaround for mbedtls trying to use msvc options on clang
        if (CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            set(CUSTOM_SIMULATE_ID "Clang")
        else()
            set(CUSTOM_SIMULATE_ID "${CMAKE_CXX_SIMULATE_ID}")
        endif()

        # include mbedtls as subproject
        CPMAddPackage(
            URI "gh:Mbed-TLS/mbedtls@4.3.0"
            OPTIONS
                "USE_SHARED_MBEDTLS_LIBRARY OFF"
                "USE_STATIC_MBEDTLS_LIBRARY ON"
                "ENABLE_PROGRAMS OFF"
                "ENABLE_TESTING OFF"
                "CMAKE_C_SIMULATE_ID ${CUSTOM_SIMULATE_ID}"
        )
    endif()

    target_include_directories(xtls PUBLIC ${MBEDTLS_INCLUDE_DIR})
    target_compile_definitions(xtls PUBLIC XTLS_ENABLE_MBEDTLS)
    target_sources(xtls PRIVATE "src/impl/mbedtls.cpp")
    target_link_libraries(xtls PUBLIC MbedTLS::mbedtls MbedTLS::mbedx509)
endif()

# Link required dependencies (Result)
if (NOT TARGET GeodeResult)
    CPMAddPackage("gh:geode-sdk/result@1.5.0")
endif()
target_link_libraries(xtls PUBLIC GeodeResult)

# Link arc / qsox if socket api is enabled
if (XTLS_ENABLE_SOCKET)
    if (NOT TARGET qsox)
        CPMAddPackage("gh:dankmeme01/qsox#1cd9dd7")
    endif()
    target_link_libraries(xtls PUBLIC qsox)
    target_compile_definitions(xtls PUBLIC XTLS_ENABLE_SOCKET)
endif()
if (XTLS_ENABLE_ARC_SOCKET)
    if (NOT TARGET arc)
        CPMAddPackage("gh:dankmeme01/arc@1.6.6")
    endif()
    target_link_libraries(xtls PUBLIC arc)
    target_compile_definitions(xtls PUBLIC XTLS_ENABLE_ARC_SOCKET)
endif()

# Examples
if (XTLS_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()
