/* qtls_wolfssl_p.h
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

#ifndef QTLS_WOLFSSL_P_H
#define QTLS_WOLFSSL_P_H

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

#include "qsslcontext_wolfssl_p.h"

#include <QtNetwork/private/qsslsocket_p.h>
#include <QtNetwork/private/qtlsbackend_p.h>

#include <QtNetwork/qsslerror.h>

#include <QtCore/qbytearray.h>
#include <QtCore/qlist.h>

#include <memory>

QT_BEGIN_NAMESPACE

namespace QTlsPrivate {

/* The I/O callbacks use the QTcpSocket directly (as Schannel does) and
 * never emit signals; transmit() reports what they recorded. */
class TlsCryptographWolfSSL final : public TlsCryptograph,
                                    public WolfSSLCallbacks
{
    Q_DISABLE_COPY_MOVE(TlsCryptographWolfSSL)
public:
    TlsCryptographWolfSSL();
    ~TlsCryptographWolfSSL() override;

    void init(QSslSocket *qObj, QSslSocketPrivate *dObj) override;
    void checkSettingSslContext(
            std::shared_ptr<QSslContext> tlsContext) override;
    std::shared_ptr<QSslContext> sslContext() const override;

    QList<QSslError> tlsErrors() const override;

    void startClientEncryption() override;
    void startServerEncryption() override;
    void continueHandshake() override;
    void disconnectFromHost() override;
    void disconnected() override;
    QSslCipher sessionCipher() const override;
    QSsl::SslProtocol sessionProtocol() const override;

    void transmit() override;
    bool hasUndecryptedData() const override;

    /* wolfSSL callbacks */
    int ioRecv(char *buf, int size) override;
    int ioSend(const char *buf, int size) override;
    int verifyCertificate(int preverify,
                          WOLFSSL_X509_STORE_CTX *store) override;
    int handleNewSession(WOLFSSL_SESSION *session) override;
    unsigned pskClientTlsCallback(const char *hint, char *identity,
                                  unsigned maxIdentityLen, unsigned char *psk,
                                  unsigned maxPskLen) override;
    unsigned pskServerTlsCallback(const char *identity, unsigned char *psk,
                                  unsigned maxPskLen) override;
    unsigned pskClientTls13Callback(const char *cipherName, char *identity,
                                    unsigned maxIdentityLen,
                                    unsigned char *psk,
                                    unsigned maxPskLen) override;
    unsigned pskServerTls13Callback(const char *identity, unsigned char *psk,
                                    unsigned maxPskLen,
                                    const char **cipherName) override;

private:
    enum class HandshakeState {
        Initial,
        InProgress,
        Verifying, /* paused on sslErrors */
        Done,
        Renegotiating, /* unused, renegotiation is refused */
    };

    /* Only Collect is used: handshakeMustInterruptOnError() is
     * OpenSSL-only. */
    enum class VerifyMode {
        Collect,
        Interrupt,
    };

    struct CertificateError
    {
        int code = 0;
        int depth = 0;
    };

    bool initSsl();
    void destroySsl();
    void freeSsl();
    bool finishDeferredFree();
    void reset();

    bool doHandshake();
    bool verifyPeer();
    bool checkSslErrors();
    void storePeerCertificates();
    void finishHandshake();

    bool writeEncrypted();
    bool readDecrypted(bool *gotData);
    bool checkRefusedRenegotiation();
    void handleWolfSSLError(int error, QAbstractSocket::SocketError socketError,
                            const QString &context);

    bool readThrottled() const;

    QSslSocket *q = nullptr;
    QSslSocketPrivate *d = nullptr;

    std::shared_ptr<QSslContext> sslContextPointer;
    /* set by checkSettingSslContext(), kept across connections */
    bool sslContextIsShared = false;
    WOLFSSL *ssl = nullptr;

    /* A PSK slot may abort the socket inside wolfSSL_connect/accept();
     * the WOLFSSL object is freed after wolfSSL returns. */
    bool inNativeHandshake = false;
    bool sslFreeDeferred = false;
    bool contextResetDeferred = false;

    HandshakeState handshakeState = HandshakeState::Initial;
    VerifyMode verifyMode = VerifyMode::Collect;

    QList<CertificateError> certificateErrors;
    QList<QSslError> sslErrors;

    /* set by the I/O callbacks */
    bool ioClosed = false;
    bool pendingSocketError = false;

    bool pendingNewSessionTicket = false;

    /* wolfSSL asks for the TLS 1.3 PSK several times per handshake;
     * the application is asked once. */
    struct Tls13Psk
    {
        bool asked = false;
        QByteArray identity;
        QByteArray key;
    };
    Tls13Psk tls13Psk;

    /* see readThrottled() */
    qint64 bufferedBeforeRead = -1;

    bool inSetAndEmitError = false;
    bool drainingOnDisconnect = false;
    bool shutdown = false;
    bool closeNotifyReceived = false;
    bool fatalErrorDetected = false;
};

} /* namespace QTlsPrivate */

QT_END_NAMESPACE

#endif /* QTLS_WOLFSSL_P_H */
