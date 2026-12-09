/* qsslcontext_wolfssl.cpp
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of the wolfSSL TLS backend plugin for Qt.
 *
 * This file is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This file is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "qsslcontext_wolfssl_p.h"
#include "qtls_wolfssl_p.h"
#include "qtlsbackend_wolfssl_p.h"

#include <QtNetwork/private/qssldiffiehellmanparameters_p.h>
#include <QtNetwork/private/qtlsbackend_p.h>

#include <QtNetwork/qsslcertificate.h>
#include <QtNetwork/qsslcipher.h>
#include <QtNetwork/qssldiffiehellmanparameters.h>
#include <QtNetwork/qsslellipticcurve.h>
#include <QtNetwork/qsslkey.h>

#include <QtCore/qdatetime.h>

#include <algorithm>

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

QT_BEGIN_NAMESPACE

using namespace Qt::StringLiterals;

namespace QTlsPrivate {

WolfSSLCallbacks::~WolfSSLCallbacks() = default;

int WolfSSLCallbacks::handleNewSession(WOLFSSL_SESSION *session)
{
    Q_UNUSED(session);
    return 0;
}

unsigned WolfSSLCallbacks::pskClientTlsCallback(const char *hint,
                                                char *identity,
                                                unsigned maxIdentityLen,
                                                unsigned char *psk,
                                                unsigned maxPskLen)
{
    Q_UNUSED(hint);
    Q_UNUSED(identity);
    Q_UNUSED(maxIdentityLen);
    Q_UNUSED(psk);
    Q_UNUSED(maxPskLen);
    return 0;
}

unsigned WolfSSLCallbacks::pskServerTlsCallback(const char *identity,
                                                unsigned char *psk,
                                                unsigned maxPskLen)
{
    Q_UNUSED(identity);
    Q_UNUSED(psk);
    Q_UNUSED(maxPskLen);
    return 0;
}

unsigned WolfSSLCallbacks::pskClientTls13Callback(const char *cipherName,
                                                  char *identity,
                                                  unsigned maxIdentityLen,
                                                  unsigned char *psk,
                                                  unsigned maxPskLen)
{
    Q_UNUSED(cipherName);
    Q_UNUSED(identity);
    Q_UNUSED(maxIdentityLen);
    Q_UNUSED(psk);
    Q_UNUSED(maxPskLen);
    return 0;
}

unsigned WolfSSLCallbacks::pskServerTls13Callback(const char *identity,
                                                  unsigned char *psk,
                                                  unsigned maxPskLen,
                                                  const char **cipherName)
{
    Q_UNUSED(identity);
    Q_UNUSED(psk);
    Q_UNUSED(maxPskLen);
    Q_UNUSED(cipherName);
    return 0;
}

bool isDtlsProtocol(QSsl::SslProtocol protocol)
{
    switch (protocol) {
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
    case QSsl::DtlsV1_0:
    case QSsl::DtlsV1_0OrLater:
QT_WARNING_POP
    case QSsl::DtlsV1_2:
    case QSsl::DtlsV1_2OrLater:
        return true;
    default:
        return false;
    }
}

bool tls13ExternalPskRequested()
{
    /* same opt-in as the OpenSSL backend */
    return qEnvironmentVariableIsSet("QT_USE_TLS_1_3_PSK");
}

PskPolicy pskPolicy(const QSslConfiguration &configuration,
                    QSslSocket::SslMode mode)
{
    const QSsl::SslProtocol protocol = configuration.protocol();
    const bool tls12Possible = protocol != QSsl::TlsV1_3
            && protocol != QSsl::TlsV1_3OrLater;
    const bool tls13Possible = protocol != QSsl::TlsV1_2
            && !isDtlsProtocol(protocol);

    PskPolicy policy;
    if (mode == QSslSocket::SslClientMode) {
#ifndef WOLFSSL_PSK_ONE_ID
        /* The cs callback handles the TLS 1.3 ClientHello (0 = no PSK);
         * the TLS 1.2 one runs only for a TLS 1.2 PSK suite. */
        policy.clientTls12 = tls12Possible;
        policy.clientTls13 = tls13Possible;
#else
        /* wolfSSL: with WOLFSSL_PSK_ONE_ID the TLS 1.2 callback is used
         * for TLS 1.3 too and cannot say "no PSK". */
        policy.clientTls12 = !tls13Possible;
#endif
    } else if (mode == QSslSocket::SslServerMode) {
        policy.serverTls12 = tls12Possible;
        policy.serverTls13 = tls13Possible;
    }
    return policy;
}

} /* namespace QTlsPrivate */

using QTlsPrivate::WolfSSLCallbacks;

namespace {

WolfSSLCallbacks *cryptographFromSsl(WOLFSSL *ssl)
{
    return ssl ? static_cast<WolfSSLCallbacks *>(wolfSSL_GetIOReadCtx(ssl))
               : nullptr;
}

extern "C" {

int q_wolfssl_io_recv(WOLFSSL *, char *buf, int sz, void *ctx)
{
    auto *tls = static_cast<WolfSSLCallbacks *>(ctx);
    if (!tls)
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    return tls->ioRecv(buf, sz);
}

int q_wolfssl_io_send(WOLFSSL *, char *buf, int sz, void *ctx)
{
    auto *tls = static_cast<WolfSSLCallbacks *>(ctx);
    if (!tls)
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    return tls->ioSend(buf, sz);
}

int q_wolfssl_verify_callback(int preverify, WOLFSSL_X509_STORE_CTX *store)
{
    auto *tls = store ? static_cast<WolfSSLCallbacks *>(store->userCtx)
                      : nullptr;
    if (!tls) {
        qCWarning(lcTlsBackendWolfSSL,
                  "Verify callback without a TLS cryptograph");
        return preverify;
    }
    return tls->verifyCertificate(preverify, store);
}

int q_wolfssl_new_session_callback(WOLFSSL *ssl, WOLFSSL_SESSION *session)
{
    /* 0: we did not keep wolfSSL's reference */
    if (auto *tls = cryptographFromSsl(ssl))
        return tls->handleNewSession(session);
    return 0;
}

#ifndef NO_PSK
unsigned int q_wolfssl_psk_client_callback(WOLFSSL *ssl, const char *hint,
                                           char *identity,
                                           unsigned int maxIdentityLen,
                                           unsigned char *key,
                                           unsigned int maxKeyLen)
{
    if (auto *tls = cryptographFromSsl(ssl))
        return tls->pskClientTlsCallback(hint, identity, maxIdentityLen, key,
                                         maxKeyLen);
    return 0;
}

unsigned int q_wolfssl_psk_server_callback(WOLFSSL *ssl, const char *identity,
                                           unsigned char *key,
                                           unsigned int maxKeyLen)
{
    /* wolfSSL falls back to this in TLS 1.3; already asked */
    if (wolfSSL_GetVersion(ssl) == WOLFSSL_TLSV1_3)
        return 0;
    if (auto *tls = cryptographFromSsl(ssl))
        return tls->pskServerTlsCallback(identity, key, maxKeyLen);
    return 0;
}

#ifndef WOLFSSL_PSK_ONE_ID
unsigned int q_wolfssl_psk_client_cs_callback(WOLFSSL *ssl, const char *hint,
                                              char *identity,
                                              unsigned int maxIdentityLen,
                                              unsigned char *key,
                                              unsigned int maxKeyLen,
                                              const char *cipherName)
{
    Q_UNUSED(hint);
    if (auto *tls = cryptographFromSsl(ssl)) {
        return tls->pskClientTls13Callback(cipherName, identity,
                                           maxIdentityLen, key, maxKeyLen);
    }
    return 0;
}
#endif

unsigned int q_wolfssl_psk_server_tls13_callback(WOLFSSL *ssl,
                                                 const char *identity,
                                                 unsigned char *key,
                                                 unsigned int maxKeyLen,
                                                 const char **cipherName)
{
    if (auto *tls = cryptographFromSsl(ssl)) {
        return tls->pskServerTls13Callback(identity, key, maxKeyLen,
                                           cipherName);
    }
    return 0;
}
#endif /* !NO_PSK */

} /* extern "C" */

QByteArray cipherListFromConfiguration(const QSslConfiguration &configuration,
                                       bool withPsk, bool dtls)
{
    QList<QSslCipher> ciphers = configuration.ciphers();
    const auto isTls13 = [](const QSslCipher &cipher) {
        return cipher.protocol() == QSsl::TlsV1_3;
    };

    if (dtls) {
#if QT_CONFIG(dtls)
        if (ciphers.isEmpty())
            ciphers = QTlsBackend::defaultDtlsCiphers();
#endif
        ciphers.removeIf(isTls13);
    } else {
        if (ciphers.isEmpty())
            ciphers = QTlsBackend::defaultCiphers();

        /* As OpenSSL: a list without TLS 1.3 (or 1.2) suites keeps the
         * defaults for that version. */
        const bool hasTls13 = std::any_of(ciphers.cbegin(), ciphers.cend(),
                                          isTls13);
        const bool hasTls12 = std::any_of(
                ciphers.cbegin(), ciphers.cend(),
                [&isTls13](const QSslCipher &cipher) {
                    return !isTls13(cipher);
                });
        if (!hasTls13 || !hasTls12) {
            const auto defaults = QTlsBackend::defaultCiphers();
            for (const QSslCipher &cipher : defaults) {
                if (isTls13(cipher) ? !hasTls13 : !hasTls12)
                    ciphers << cipher;
            }
        }
    }

    QByteArray list;
    for (const QSslCipher &cipher : std::as_const(ciphers)) {
        if (cipher.isNull())
            continue;
        /* wolfSSL offers PSK suites even without a callback */
        if (!withPsk && cipher.authenticationMethod() == "PSK"_L1)
            continue;
        if (!list.isEmpty())
            list.append(':');
        list.append(cipher.name().toLatin1());
    }
    return list;
}

} /* unnamed namespace */

QSslContext::~QSslContext()
{
    if (session)
        wolfSSL_SESSION_free(session);
    if (ctx)
        wolfSSL_CTX_free(ctx);
}

std::shared_ptr<QSslContext> QSslContext::sharedFromConfiguration(
        QSslSocket::SslMode mode, const QSslConfiguration &configuration,
        bool allowRootCertOnDemandLoading)
{
    struct AccessToPrivateCtor : QSslContext {};
    std::shared_ptr<QSslContext> sslContext
            = std::make_shared<AccessToPrivateCtor>();
    sslContext->init(mode, configuration, allowRootCertOnDemandLoading);
    return sslContext;
}

void QSslContext::setError(const QString &description)
{
    errorStr = description;
    errorCode = QSslError::UnspecifiedError;
}

void QSslContext::init(QSslSocket::SslMode mode,
                       const QSslConfiguration &configuration,
                       bool allowRootCertOnDemandLoading)
{
    sslConfiguration = configuration;
    m_mode = mode;
    errorCode = QSslError::NoError;

    const bool client = mode == QSslSocket::SslClientMode;

    WOLFSSL_METHOD *method = nullptr;
    bool needsMinimumTls12 = false;
    switch (configuration.protocol()) {
    case QSsl::TlsV1_2:
        method = client ? wolfTLSv1_2_client_method()
                        : wolfTLSv1_2_server_method();
        break;
    case QSsl::TlsV1_3:
    case QSsl::TlsV1_3OrLater:
        method = client ? wolfTLSv1_3_client_method()
                        : wolfTLSv1_3_server_method();
        break;
    case QSsl::AnyProtocol:
    case QSsl::SecureProtocols:
    case QSsl::TlsV1_2OrLater:
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
    /* no TLS 1.0/1.1, as OpenSSL at its default security level */
    case QSsl::TlsV1_0OrLater:
    case QSsl::TlsV1_1OrLater:
QT_WARNING_POP
        method = client ? wolfTLS_client_method() : wolfTLS_server_method();
        needsMinimumTls12 = true;
        break;
#if QT_CONFIG(wolfssl_dtls)
    /* DTLS 1.2 only */
    case QSsl::DtlsV1_2:
    case QSsl::DtlsV1_2OrLater:
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
    case QSsl::DtlsV1_0OrLater:
QT_WARNING_POP
        method = client ? wolfDTLSv1_2_client_method()
                        : wolfDTLSv1_2_server_method();
        break;
#endif
    default:
        break;
    }

    if (!method) {
        setError(QSslSocket::tr("Error creating SSL context (%1)")
                         .arg(QSslSocket::tr("unsupported protocol")));
        return;
    }

    ctx = wolfSSL_CTX_new(method);
    if (!ctx) {
        setError(QSslSocket::tr("Error creating SSL context (%1)")
                         .arg(QTlsBackendWolfSSL::errorString(MEMORY_E)));
        return;
    }

    if (needsMinimumTls12) {
        const int ret = wolfSSL_CTX_SetMinVersion(ctx, WOLFSSL_TLSV1_2);
        if (ret != WOLFSSL_SUCCESS) {
            setError(QSslSocket::tr(
                    "Error while setting the minimal protocol version"));
            return;
        }
    }

    /* the I/O context is set per WOLFSSL */
    wolfSSL_CTX_SetIORecv(ctx, q_wolfssl_io_recv);
    wolfSSL_CTX_SetIOSend(ctx, q_wolfssl_io_send);

#ifndef NO_PSK
    const QTlsPrivate::PskPolicy psk
            = QTlsPrivate::pskPolicy(configuration, mode);
    const bool withPsk = psk.any();
#else
    const bool withPsk = false;
#endif
    const QByteArray cipherList = cipherListFromConfiguration(
            configuration, withPsk,
            QTlsPrivate::isDtlsProtocol(configuration.protocol()));
    if (cipherList.isEmpty()
        || wolfSSL_CTX_set_cipher_list(ctx, cipherList.constData())
                != WOLFSSL_SUCCESS) {
        setError(QSslSocket::tr("Invalid or empty cipher list (%1)")
                         .arg(QString::fromLatin1(cipherList)));
        return;
    }

    if (!client
        && configuration.testSslOption(
                QSsl::SslOptionDisableServerCipherPreference)) {
        wolfSSL_CTX_UseClientSuites(ctx);
    }

    /* skip expired CAs, as the OpenSSL backend */
    const QDateTime now = QDateTime::currentDateTimeUtc();
    const auto caCertificates = configuration.caCertificates();
    for (const QSslCertificate &caCertificate : caCertificates) {
        if (caCertificate.expiryDate() < now)
            continue;
        const QByteArray der = caCertificate.toDer();
        const int ret = wolfSSL_CTX_load_verify_buffer(
                ctx, reinterpret_cast<const unsigned char *>(der.constData()),
                long(der.size()), WOLFSSL_FILETYPE_ASN1);
        if (ret != WOLFSSL_SUCCESS) {
            qCWarning(lcTlsBackendWolfSSL)
                    << "Failed to add a CA certificate:"
                    << QTlsBackendWolfSSL::errorString(ret);
        }
    }

    /* System CAs are loaded at start-up; no on-demand loading, so no
     * roots from Windows Update. */
    Q_UNUSED(allowRootCertOnDemandLoading);

    if (!configuration.localCertificate().isNull()) {
        const QSslKey privateKey = configuration.privateKey();
        if (privateKey.isNull()) {
            setError(
                    QSslSocket::tr("Cannot provide a certificate with no key"));
            return;
        }
        if (privateKey.algorithm() == QSsl::Opaque) {
            setError(QSslSocket::tr("Error loading private key, %1")
                             .arg(QSslSocket::tr(
                                     "opaque keys are not supported")));
            return;
        }

        QByteArray chainPem = configuration.localCertificate().toPem();
        const auto chain = configuration.localCertificateChain();
        for (qsizetype i = 1; i < chain.size(); ++i)
            chainPem += chain.at(i).toPem();

        int ret = wolfSSL_CTX_use_certificate_chain_buffer(
                ctx,
                reinterpret_cast<const unsigned char *>(chainPem.constData()),
                long(chainPem.size()));
        if (ret != WOLFSSL_SUCCESS) {
            setError(QSslSocket::tr("Error loading local certificate, %1")
                             .arg(QTlsBackendWolfSSL::errorString(ret)));
            return;
        }

        const QByteArray keyDer = privateKey.toDer();
        ret = wolfSSL_CTX_use_PrivateKey_buffer(
                ctx,
                reinterpret_cast<const unsigned char *>(keyDer.constData()),
                long(keyDer.size()), WOLFSSL_FILETYPE_ASN1);
        if (ret != WOLFSSL_SUCCESS) {
            setError(QSslSocket::tr("Error loading private key, %1")
                             .arg(QTlsBackendWolfSSL::errorString(ret)));
            return;
        }

        ret = wolfSSL_CTX_check_private_key(ctx);
        if (ret != WOLFSSL_SUCCESS) {
            setError(QSslSocket::tr(
                             "Private key does not certify public key, %1")
                             .arg(QTlsBackendWolfSSL::errorString(ret)));
            return;
        }
    }

    /* the callback only collects errors; Qt decides later */
    if (configuration.peerVerifyMode() == QSslSocket::VerifyNone) {
        wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, nullptr);
    } else {
        int verifyMode = WOLFSSL_VERIFY_PEER;
        if (!client && configuration.missingCertificateIsFatal())
            verifyMode |= WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        wolfSSL_CTX_set_verify(ctx, verifyMode, q_wolfssl_verify_callback);
    }

    if (configuration.peerVerifyDepth() != 0)
        wolfSSL_CTX_set_verify_depth(ctx, configuration.peerVerifyDepth());

#ifdef HAVE_SESSION_TICKET
    const bool ticketsDisabled
            = configuration.testSslOption(QSsl::SslOptionDisableSessionTickets);
    if (client) {
        if (!ticketsDisabled)
            wolfSSL_CTX_UseSessionTicket(ctx);
    } else if (ticketsDisabled) {
        wolfSSL_CTX_NoTicketTLSv12(ctx);
#ifdef WOLFSSL_TLS13
        wolfSSL_CTX_no_ticket_TLSv13(ctx);
#endif
    }
#endif /* HAVE_SESSION_TICKET */

    /* needs HAVE_EXT_CACHE */
    if (client)
        wolfSSL_CTX_sess_set_new_cb(ctx, q_wolfssl_new_session_callback);

    if (!configuration.sessionTicket().isEmpty())
        m_sessionASN1 = configuration.sessionTicket();

    const QSslDiffieHellmanParameters dhParameters
            = configuration.diffieHellmanParameters();
    if (!dhParameters.isValid()) {
        setError(QSslSocket::tr("Diffie-Hellman parameters are not valid"));
        return;
    }
#ifndef NO_DH
    if (!client && !dhParameters.isEmpty()) {
        const QByteArray &der = dhParameters.d->derData;
        const int ret = wolfSSL_CTX_SetTmpDH_buffer(
                ctx, reinterpret_cast<const unsigned char *>(der.constData()),
                long(der.size()), WOLFSSL_FILETYPE_ASN1);
        if (ret != WOLFSSL_SUCCESS) {
            qCWarning(lcTlsBackendWolfSSL)
                    << "Failed to set the Diffie-Hellman parameters:"
                    << QTlsBackendWolfSSL::errorString(ret);
        }
    }
#endif /* !NO_DH */

#ifndef NO_PSK
    if (psk.clientTls12)
        wolfSSL_CTX_set_psk_client_callback(ctx, q_wolfssl_psk_client_callback);
#ifndef WOLFSSL_PSK_ONE_ID
    if (psk.clientTls13) {
        wolfSSL_CTX_set_psk_client_cs_callback(
                ctx, q_wolfssl_psk_client_cs_callback);
    }
#endif
    if (psk.serverTls12) {
        wolfSSL_CTX_set_psk_server_callback(ctx, q_wolfssl_psk_server_callback);
        const QByteArray hint = configuration.preSharedKeyIdentityHint();
        if (!hint.isEmpty())
            wolfSSL_CTX_use_psk_identity_hint(ctx, hint.constData());
    }
    if (psk.serverTls13) {
        wolfSSL_CTX_set_psk_server_tls13_callback(
                ctx, q_wolfssl_psk_server_tls13_callback);
    }

    /* TLS 1.3 PSK uses SHA-256, as with OpenSSL: the first such suite */
    if (psk.clientTls13 || psk.serverTls13) {
        const auto names = cipherList.split(':');
        for (const QByteArray &name : names) {
            if (name.startsWith("TLS13-") && name.endsWith("-SHA256")) {
                m_tls13PskCipher = name;
                break;
            }
        }
        qCDebug(lcTlsBackendWolfSSL) << "TLS 1.3 external PSK cipher suite:"
                                     << m_tls13PskCipher;
    }
#endif /* !NO_PSK */

    const QList<QSslEllipticCurve> curves = configuration.ellipticCurves();
    if (!curves.isEmpty()) {
        QList<int> groups;
        for (const QSslEllipticCurve &curve : curves) {
            const int group = QTlsBackendWolfSSL::tlsGroupForCurve(curve.id);
            if (group && !groups.contains(group))
                groups << group;
        }
        if (groups.isEmpty()) {
            setError(QSslSocket::tr(
                             "Error when setting the elliptic curves (%1)")
                             .arg(QSslSocket::tr(
                                     "no curve is supported by wolfSSL")));
            return;
        }
        if (groups.size() > WOLFSSL_MAX_GROUP_COUNT) {
            setError(QSslSocket::tr(
                             "Error when setting the elliptic curves (%1)")
                             .arg(QSslSocket::tr(
                                          "wolfSSL accepts at most %1 curves")
                                          .arg(WOLFSSL_MAX_GROUP_COUNT)));
            return;
        }
        const int ret = wolfSSL_CTX_set_groups(ctx, groups.data(),
                                               int(groups.size()));
        if (ret != WOLFSSL_SUCCESS) {
            setError(QSslSocket::tr(
                             "Error when setting the elliptic curves (%1)")
                             .arg(QTlsBackendWolfSSL::errorString(ret)));
            return;
        }
    }
}

WOLFSSL *QSslContext::createSsl()
{
    if (!ctx)
        return nullptr;

    WOLFSSL *ssl = wolfSSL_new(ctx);
    if (!ssl)
        return nullptr;

    if (m_mode == QSslSocket::SslClientMode) {
        if (!session && !m_sessionASN1.isEmpty()
            && !sslConfiguration.testSslOption(
                    QSsl::SslOptionDisableSessionPersistence)) {
            const auto *data = reinterpret_cast<const unsigned char *>(
                    m_sessionASN1.constData());
            session = wolfSSL_d2i_SSL_SESSION(nullptr, &data,
                                              long(m_sessionASN1.size()));
            if (!session)
                qCWarning(lcTlsBackendWolfSSL,
                          "Could not restore the persisted TLS session");
        }

        if (session && wolfSSL_set_session(ssl, session) != WOLFSSL_SUCCESS) {
            qCDebug(lcTlsBackendWolfSSL,
                    "Could not resume the cached TLS session");
            wolfSSL_SESSION_free(session);
            session = nullptr;
        }
    }

    return ssl;
}

bool QSslContext::cacheSession(WOLFSSL *ssl)
{
    WOLFSSL_SESSION *current = wolfSSL_get1_session(ssl);
    if (!current)
        return false;
    cacheSession(current);
    wolfSSL_SESSION_free(current);
    return true;
}

void QSslContext::cacheSession(WOLFSSL_SESSION *newSession)
{
    if (!newSession || newSession == session)
        return;

    if (wolfSSL_SESSION_up_ref(newSession) != WOLFSSL_SUCCESS)
        return;
    if (session)
        wolfSSL_SESSION_free(session);
    session = newSession;

    if (sslConfiguration.testSslOption(
                QSsl::SslOptionDisableSessionPersistence)) {
        return;
    }

    const int size = wolfSSL_i2d_SSL_SESSION(session, nullptr);
    if (size <= 0) {
        qCWarning(lcTlsBackendWolfSSL,
                  "Could not store persistent version of the TLS session");
        return;
    }
    QByteArray asn1(size, Qt::Uninitialized);
    auto *data = reinterpret_cast<unsigned char *>(asn1.data());
    if (wolfSSL_i2d_SSL_SESSION(session, &data) != size) {
        qCWarning(lcTlsBackendWolfSSL,
                  "Could not store persistent version of the TLS session");
        return;
    }
    m_sessionASN1 = asn1;
    m_sessionTicketLifeTimeHint
            = int(wolfSSL_SESSION_get_ticket_lifetime_hint(session));
}

QT_END_NAMESPACE
