set(mbedtls_version "4.3.0")
set(mbedtls_hash "1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18")
CPMAddPackage(
    NAME mbedtls_src
    VERSION "${mbedtls_version}"
    URL "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${mbedtls_version}/mbedtls-${mbedtls_version}.tar.bz2"
    URL_HASH "SHA256=${mbedtls_hash}"
    DOWNLOAD_ONLY YES
)

# workaround for mbedtls trying to use msvc options on clang
if (CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    set(CUSTOM_SIMULATE_ID "Clang")
else()
    set(CUSTOM_SIMULATE_ID "${CMAKE_CXX_SIMULATE_ID}")
endif()

set("USE_SHARED_MBEDTLS_LIBRARY" OFF)
set("USE_STATIC_MBEDTLS_LIBRARY" ON)
set("ENABLE_PROGRAMS" OFF)
set("ENABLE_TESTING" OFF)
set("CMAKE_C_SIMULATE_ID" "${CUSTOM_SIMULATE_ID}")
add_subdirectory("${mbedtls_src_SOURCE_DIR}" mbedtls)