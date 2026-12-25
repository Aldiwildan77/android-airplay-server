# Shadows openssl-cmake's module of the same name (this directory comes first in CMAKE_MODULE_PATH).
# Same build, but the source comes from the official OpenSSL release instead of a third-party
# mirror, and must match a pinned checksum.

if(NOT OPENSSL_BUILD_HASH)
    message(FATAL_ERROR "OPENSSL_BUILD_HASH must be set: refusing to build unverified OpenSSL sources")
endif()

set(_openssl_module "${CMAKE_CURRENT_LIST_DIR}/../third_party/openssl-cmake/cmake/BuildOpenSSL.cmake")
set(_openssl_mirror "https://mirror.viaduck.org/openssl/")
set(_openssl_official "https://github.com/openssl/openssl/releases/download/openssl-\${OPENSSL_BUILD_VERSION}/")

file(READ "${_openssl_module}" _openssl_build)
string(FIND "${_openssl_build}" "${_openssl_mirror}" _openssl_found)
if(_openssl_found EQUAL -1)
    message(FATAL_ERROR "openssl-cmake changed its download URL: review ${_openssl_module}")
endif()
string(REPLACE "${_openssl_mirror}" "${_openssl_official}" _openssl_build "${_openssl_build}")
file(WRITE "${CMAKE_BINARY_DIR}/BuildOpenSSLOfficial.cmake" "${_openssl_build}")
include("${CMAKE_BINARY_DIR}/BuildOpenSSLOfficial.cmake")
