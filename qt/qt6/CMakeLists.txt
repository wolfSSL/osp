# Copyright (C) 2026 wolfSSL Inc.
# SPDX-License-Identifier: GPL-3.0-or-later

# wolfSSL TLS backend for Qt 6, built as an external plugin against an
# installed Qt. See README.md.

cmake_minimum_required(VERSION 3.16)

project(QtWolfSSLBackend VERSION 1.0.0 LANGUAGES CXX)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

set(CMAKE_AUTOMOC ON)

# The private API dependency is intended and documented (README.md).
set(QT_NO_PRIVATE_MODULE_WARNING ON)
find_package(Qt6 REQUIRED COMPONENTS Core Network)
# Qt 6.9 and later need the private module requested explicitly.
if(Qt6_VERSION VERSION_GREATER_EQUAL 6.9)
    find_package(Qt6 REQUIRED COMPONENTS NetworkPrivate)
endif()

# Install into Qt's own plugin directory by default (see install() below).
if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    set(CMAKE_INSTALL_PREFIX "${QT6_INSTALL_PREFIX}" CACHE PATH
        "Install prefix" FORCE)
endif()

# The plugin implements QTlsBackend, which is private Qt API. Build it
# against the Qt minor version it was written for, and rebuild it for each
# new Qt minor version.
set(QT_WOLFSSL_QT_VERSION 6.12)
option(QT_WOLFSSL_IGNORE_QT_VERSION
    "Build against a Qt version other than ${QT_WOLFSSL_QT_VERSION}" OFF)
if(NOT Qt6_VERSION_MAJOR EQUAL 6
        OR NOT "${Qt6_VERSION_MAJOR}.${Qt6_VERSION_MINOR}"
        VERSION_EQUAL QT_WOLFSSL_QT_VERSION)
    if(QT_WOLFSSL_IGNORE_QT_VERSION)
        message(WARNING "Building against Qt ${Qt6_VERSION}; this source "
            "is for Qt ${QT_WOLFSSL_QT_VERSION}.")
    else()
        message(FATAL_ERROR "Qt ${Qt6_VERSION} found; this source is for "
            "Qt ${QT_WOLFSSL_QT_VERSION}. Set QT_WOLFSSL_IGNORE_QT_VERSION=ON "
            "to try anyway.")
    endif()
endif()

# The plugin also compiles qtbase/src/plugins/tls/shared (Qt's generic
# X.509 and key code, which Qt does not install), so it needs the qtbase
# source tree of the Qt it is built against. The Qt online installer puts it
# in Qt/<version>/Src/qtbase with the "Sources" component.
set(QT_WOLFSSL_QTBASE_SOURCE "" CACHE PATH
    "qtbase source tree of the Qt version the plugin is built against")
if(NOT QT_WOLFSSL_QTBASE_SOURCE
        AND EXISTS "${QT6_INSTALL_PREFIX}/../Src/qtbase/.cmake.conf")
    get_filename_component(QT_WOLFSSL_QTBASE_SOURCE
        "${QT6_INSTALL_PREFIX}/../Src/qtbase" ABSOLUTE)
    set(QT_WOLFSSL_QTBASE_SOURCE "${QT_WOLFSSL_QTBASE_SOURCE}" CACHE PATH
        "qtbase source tree of the Qt version the plugin is built against"
        FORCE)
endif()
set(QT_WOLFSSL_SHARED "${QT_WOLFSSL_QTBASE_SOURCE}/src/plugins/tls/shared")
if(NOT QT_WOLFSSL_QTBASE_SOURCE
        OR NOT EXISTS "${QT_WOLFSSL_SHARED}/qx509_generic.cpp")
    message(FATAL_ERROR "Set QT_WOLFSSL_QTBASE_SOURCE to the qtbase source "
        "tree of Qt ${Qt6_VERSION} (it must contain "
        "src/plugins/tls/shared).")
endif()
file(STRINGS "${QT_WOLFSSL_QTBASE_SOURCE}/.cmake.conf" _qtbase_version
    REGEX "^set\\(QT_REPO_MODULE_VERSION \"[0-9.]+\"\\)")
string(REGEX MATCH "[0-9]+\\.[0-9]+\\.[0-9]+" _qtbase_version
    "${_qtbase_version}")
if(NOT _qtbase_version VERSION_EQUAL Qt6_VERSION)
    message(WARNING "qtbase source ${_qtbase_version} "
        "(${QT_WOLFSSL_QTBASE_SOURCE}) does not match Qt ${Qt6_VERSION}.")
endif()

if(NOT QT_FEATURE_ssl)
    message(FATAL_ERROR "Qt was built without the ssl feature, so it has no "
        "QSslSocket. Build Qt with OpenSSL headers available, or with the "
        "ssl feature enabled for external TLS backends (README.md).")
endif()

if(QT_FEATURE_static)
    message(FATAL_ERROR "Only shared Qt builds are supported.")
endif()

find_package(WrapWolfSSL REQUIRED)

include(CheckCXXSourceCompiles)
include(CMakePushCheckState)

cmake_push_check_state(RESET)
set(CMAKE_REQUIRED_LIBRARIES WrapWolfSSL::WrapWolfSSL)
set(CMAKE_REQUIRED_QUIET ON)

check_cxx_source_compiles("
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/version.h>
#if !defined(LIBWOLFSSL_VERSION_HEX) || LIBWOLFSSL_VERSION_HEX < 0x05009002
#  error wolfSSL 5.9.2 or later is required
#endif
#if defined(WOLFSSL_NO_TLS12) || !defined(WOLFSSL_TLS13)
#  error wolfSSL without TLS 1.2 or TLS 1.3 support
#endif
#if !defined(SESSION_CERTS)
#  error wolfSSL without the peer certificate chain (--enable-sessioncerts)
#endif
#if !defined(WOLFSSL_ALWAYS_VERIFY_CB)
#  error wolfSSL without WOLFSSL_ALWAYS_VERIFY_CB
#endif
#if !defined(HAVE_SNI)
#  error wolfSSL without SNI (--enable-sni)
#endif
#if !defined(HAVE_EXT_CACHE) || defined(NO_SESSION_CACHE)
#  error wolfSSL without session serialization (-DHAVE_EXT_CACHE)
#endif
int main()
{
    wolfSSL_Init();
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLS_client_method());
    wolfSSL_CTX_SetIORecv(ctx, nullptr);
    wolfSSL_CTX_SetIOSend(ctx, nullptr);
    wolfSSL_i2d_SSL_SESSION(nullptr, nullptr);
    wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    return 0;
}" QT_WOLFSSL_USABLE)

if(NOT QT_WOLFSSL_USABLE)
    message(FATAL_ERROR "wolfSSL ${WrapWolfSSL_VERSION} is not usable: it "
        "must be 5.9.2 or later, with TLS 1.2 and 1.3, "
        "--enable-sni, --enable-sessioncerts, -DWOLFSSL_ALWAYS_VERIFY_CB and "
        "-DHAVE_EXT_CACHE (README.md). "
        "See CMakeFiles/CMakeConfigureLog.yaml for the compiler output.")
endif()

check_cxx_source_compiles("
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#if !defined(WOLFSSL_DTLS) || !defined(WOLFSSL_DTLS_MTU)
#  error wolfSSL without DTLS (--enable-dtls --enable-dtls-mtu)
#endif
int main()
{
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfDTLSv1_2_server_method());
    WOLFSSL *ssl = wolfSSL_new(ctx);
    wolfSSL_dtls_set_using_nonblock(ssl, 1);
    wolfSSL_dtls_set_mtu(ssl, 1400);
    wolfSSL_DTLS_SetCookieSecret(ssl, nullptr, 0);
    wolfDTLS_accept_stateless(ssl);
    wolfDTLS_SetChGoodCb(ssl, nullptr, nullptr);
    wolfSSL_dtls_got_timeout(ssl);
    /* Added after wolfSSL 5.9.4: DTLS needs wolfSSL master for now. */
    wolfSSL_disable_cookie(ssl);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return 0;
}" QT_WOLFSSL_HAVE_DTLS)

cmake_pop_check_state()

# DTLS needs QDtls in Qt (the dtls feature) and DTLS in wolfSSL; without
# either, the plugin is built for TLS only. The sources
# test QT_CONFIG(wolfssl_dtls), as they would inside qtbase.
option(QT_WOLFSSL_DTLS "Build DTLS support (QDtls, QDtlsClientVerifier)" ON)
if(QT_WOLFSSL_DTLS AND QT_FEATURE_dtls AND QT_FEATURE_udpsocket
        AND QT_WOLFSSL_HAVE_DTLS)
    set(QT_WOLFSSL_DTLS_ENABLED ON)
else()
    set(QT_WOLFSSL_DTLS_ENABLED OFF)
endif()

qt_add_plugin(QTlsBackendWolfSSLPlugin
    OUTPUT_NAME qwolfsslbackend
    CLASS_NAME QTlsBackendWolfSSL
    PLUGIN_TYPE tls
)

target_sources(QTlsBackendWolfSSLPlugin PRIVATE
    ${QT_WOLFSSL_SHARED}/qtlskey_base_p.h
    ${QT_WOLFSSL_SHARED}/qtlskey_base.cpp
    ${QT_WOLFSSL_SHARED}/qtlskey_generic_p.h
    ${QT_WOLFSSL_SHARED}/qtlskey_generic.cpp
    ${QT_WOLFSSL_SHARED}/qx509_base_p.h
    ${QT_WOLFSSL_SHARED}/qx509_base.cpp
    ${QT_WOLFSSL_SHARED}/qx509_generic_p.h
    ${QT_WOLFSSL_SHARED}/qx509_generic.cpp
    ${QT_WOLFSSL_SHARED}/qasn1element_p.h
    ${QT_WOLFSSL_SHARED}/qasn1element.cpp
    src/wolfssl/qsslcontext_wolfssl.cpp src/wolfssl/qsslcontext_wolfssl_p.h
    src/wolfssl/qtls_wolfssl.cpp src/wolfssl/qtls_wolfssl_p.h
    src/wolfssl/qtlsbackend_wolfssl.cpp src/wolfssl/qtlsbackend_wolfssl_p.h
    src/wolfssl/qtlskey_wolfssl.cpp src/wolfssl/qtlskey_wolfssl_p.h
    src/wolfssl/qx509_wolfssl.cpp src/wolfssl/qx509_wolfssl_p.h
)

if(QT_WOLFSSL_DTLS_ENABLED)
    target_sources(QTlsBackendWolfSSLPlugin PRIVATE
        ${QT_WOLFSSL_SHARED}/qdtls_base.cpp
        ${QT_WOLFSSL_SHARED}/qdtls_base_p.h
        src/wolfssl/qdtls_wolfssl.cpp src/wolfssl/qdtls_wolfssl_p.h
    )
    target_compile_definitions(QTlsBackendWolfSSLPlugin PRIVATE
        QT_FEATURE_wolfssl_dtls=1)
else()
    target_compile_definitions(QTlsBackendWolfSSLPlugin PRIVATE
        QT_FEATURE_wolfssl_dtls=-1)
endif()

if(APPLE)
    target_sources(QTlsBackendWolfSSLPlugin PRIVATE
        ${QT_WOLFSSL_SHARED}/qsslsocket_mac_shared.cpp)
    target_link_libraries(QTlsBackendWolfSSLPlugin PRIVATE
        "-framework CoreFoundation" "-framework Security")
endif()

if(WIN32)
    target_sources(QTlsBackendWolfSSLPlugin PRIVATE
        ${QT_WOLFSSL_SHARED}/qwincrypt_p.h)
    target_link_libraries(QTlsBackendWolfSSLPlugin PRIVATE crypt32)
endif()

target_compile_features(QTlsBackendWolfSSLPlugin PRIVATE cxx_std_17)

# The sources include "../shared/...", as inside qtbase. Searched from the
# shared directory itself, that path resolves to the same directory.
target_include_directories(QTlsBackendWolfSSLPlugin PRIVATE
    "${QT_WOLFSSL_SHARED}")

# Keep the run-time paths to the Qt and wolfSSL libraries the plugin was
# built against, so that it does not pick up another libwolfssl or Qt from
# the system library directories. INSTALL_RPATH_USE_LINK_PATH is not enough:
# it drops directories inside this source tree.
if(UNIX)
    set(_qt_wolfssl_rpath "${QT6_INSTALL_PREFIX}/${QT6_INSTALL_LIBS}")
    if(WrapWolfSSL_LIBRARY_DIR)
        list(APPEND _qt_wolfssl_rpath "${WrapWolfSSL_LIBRARY_DIR}")
    endif()
    list(REMOVE_DUPLICATES _qt_wolfssl_rpath)
    foreach(_dir IN LISTS CMAKE_PLATFORM_IMPLICIT_LINK_DIRECTORIES
            CMAKE_CXX_IMPLICIT_LINK_DIRECTORIES)
        list(REMOVE_ITEM _qt_wolfssl_rpath "${_dir}")
    endforeach()
    set_target_properties(QTlsBackendWolfSSLPlugin PROPERTIES
        INSTALL_RPATH "${_qt_wolfssl_rpath}")
endif()

target_link_libraries(QTlsBackendWolfSSLPlugin PRIVATE
    Qt6::NetworkPrivate
    WrapWolfSSL::WrapWolfSSL
)

target_compile_definitions(QTlsBackendWolfSSLPlugin PRIVATE
    "QT_ENABLE_STRICT_MODE_UP_TO=QT_VERSION_CHECK(6,11,0)"
    QT_NO_CAST_FROM_ASCII
)

# Install into Qt's own plugin directory by default, where every Qt
# application finds it. Set CMAKE_INSTALL_PREFIX to install elsewhere and
# point QT_PLUGIN_PATH (or QCoreApplication::addLibraryPath()) at
# <prefix>/plugins.
if(DEFINED QT6_INSTALL_PLUGINS)
    set(QT_WOLFSSL_PLUGIN_DIR "${QT6_INSTALL_PLUGINS}/tls")
else()
    set(QT_WOLFSSL_PLUGIN_DIR "plugins/tls")
endif()
install(TARGETS QTlsBackendWolfSSLPlugin
    LIBRARY DESTINATION "${QT_WOLFSSL_PLUGIN_DIR}"
    RUNTIME DESTINATION "${QT_WOLFSSL_PLUGIN_DIR}"
)

message(STATUS "Qt:        ${Qt6_VERSION} (${QT6_INSTALL_PREFIX})")
message(STATUS "qtbase:    ${_qtbase_version} (${QT_WOLFSSL_QTBASE_SOURCE})")
message(STATUS "wolfSSL:   ${WrapWolfSSL_VERSION} (${WrapWolfSSL_LIBRARY_DIR})")
message(STATUS "DTLS:      ${QT_WOLFSSL_DTLS_ENABLED}")
message(STATUS "Installs:  ${CMAKE_INSTALL_PREFIX}/${QT_WOLFSSL_PLUGIN_DIR}")
