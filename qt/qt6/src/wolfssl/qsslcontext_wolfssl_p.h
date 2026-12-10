/* qsslcontext_wolfssl_p.h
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

#ifndef QSSLCONTEXT_WOLFSSL_P_H
#define QSSLCONTEXT_WOLFSSL_P_H

/*
 *  W A R N I N G
 *  -------------
 *
 * This file is not part of the Qt API.  It exists purely as an
 * implementation detail.  This header file may change from version to
 * version without notice, or even be removed.
 *
 * We mean it.
 */

#include <QtNetwork/private/qtnetworkglobal_p.h>

#include <QtNetwork/qsslconfiguration.h>
#include <QtNetwork/qsslerror.h>
#include <QtNetwork/qsslsocket.h>

#include <QtCore/qbytearray.h>
#include <QtCore/qstring.h>

#include <memory>

/* wolfssl/options.h must come first, so do not include wolfSSL here. */
struct WOLFSSL_CTX;
struct WOLFSSL;
struct WOLFSSL_SESSION;
struct WOLFSSL_X509_STORE_CTX;

QT_BEGIN_NAMESPACE

namespace QTlsPrivate {

/* Owner of a WOLFSSL (TLS socket or DTLS connection). Set as its I/O and
 * cert callback context; always pass a WolfSSLCallbacks pointer. */
class WolfSSLCallbacks
{
public:
    virtual ~WolfSSLCallbacks();

    virtual int ioRecv(char *buf, int size) = 0;
    virtual int ioSend(const char *buf, int size) = 0;
    virtual int verifyCertificate(int preverify,
                                  WOLFSSL_X509_STORE_CTX *store) = 0;

    virtual int handleNewSession(WOLFSSL_SESSION *session);
    virtual unsigned pskClientTlsCallback(const char *hint, char *identity,
                                          unsigned maxIdentityLen,
                                          unsigned char *psk,
                                          unsigned maxPskLen);
    virtual unsigned pskServerTlsCallback(const char *identity,
                                          unsigned char *psk,
                                          unsigned maxPskLen);
    virtual unsigned pskClientTls13Callback(const char *cipherName,
                                            char *identity,
                                            unsigned maxIdentityLen,
                                            unsigned char *psk,
                                            unsigned maxPskLen);
    virtual unsigned pskServerTls13Callback(const char *identity,
                                            unsigned char *psk,
                                            unsigned maxPskLen,
                                            const char **cipherName);
};

/* QSsl::DtlsV1_0 ... DtlsV1_2OrLater */
bool isDtlsProtocol(QSsl::SslProtocol protocol);

/* PSK callbacks to register, for both the CTX and each WOLFSSL. */
struct PskPolicy
{
    bool clientTls12 = false;
    bool clientTls13 = false;
    bool serverTls12 = false;
    bool serverTls13 = false;

    bool any() const
    {
        return clientTls12 || clientTls13 || serverTls12 || serverTls13;
    }
};

PskPolicy pskPolicy(const QSslConfiguration &configuration,
                    QSslSocket::SslMode mode);
bool tls13ExternalPskRequested();

} /* namespace QTlsPrivate */

/* WOLFSSL_CTX built from a QSslConfiguration; caches the last session. */
class QSslContext
{
public:
    Q_DISABLE_COPY_MOVE(QSslContext)

    ~QSslContext();

    static std::shared_ptr<QSslContext> sharedFromConfiguration(
            QSslSocket::SslMode mode, const QSslConfiguration &configuration,
            bool allowRootCertOnDemandLoading);

    QSslError::SslError error() const { return errorCode; }
    QString errorString() const { return errorStr; }

    /* caller frees */
    WOLFSSL *createSsl();

    bool cacheSession(WOLFSSL *ssl);
    void cacheSession(WOLFSSL_SESSION *session);

    QByteArray sessionASN1() const { return m_sessionASN1; }
    void setSessionASN1(const QByteArray &sessionASN1)
    {
        m_sessionASN1 = sessionASN1;
    }
    int sessionTicketLifeTimeHint() const
    {
        return m_sessionTicketLifeTimeHint;
    }

    QSslSocket::SslMode mode() const { return m_mode; }

    /* TLS 1.3 suite for external PSK, or nullptr */
    const char *tls13PskCipher() const
    {
        return m_tls13PskCipher.isEmpty() ? nullptr
                                          : m_tls13PskCipher.constData();
    }

private:
    QSslContext() = default;

    void init(QSslSocket::SslMode mode, const QSslConfiguration &configuration,
              bool allowRootCertOnDemandLoading);
    void setError(const QString &description);

    WOLFSSL_CTX *ctx = nullptr;
    WOLFSSL_SESSION *session = nullptr;
    QByteArray m_sessionASN1;
    QByteArray m_tls13PskCipher;
    int m_sessionTicketLifeTimeHint = -1;
    QSslError::SslError errorCode = QSslError::NoError;
    QString errorStr;
    QSslConfiguration sslConfiguration;
    QSslSocket::SslMode m_mode = QSslSocket::UnencryptedMode;
};

QT_END_NAMESPACE

#endif /* QSSLCONTEXT_WOLFSSL_P_H */
