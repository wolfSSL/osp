/* qdtls_wolfssl_p.h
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

#ifndef QDTLS_WOLFSSL_P_H
#define QDTLS_WOLFSSL_P_H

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

QT_REQUIRE_CONFIG(wolfssl_dtls);

#include "qsslcontext_wolfssl_p.h"
#include "../shared/qdtls_base_p.h"

#include <QtNetwork/private/qtlsbackend_p.h>

#include <QtNetwork/qhostaddress.h>
#include <QtNetwork/qsslpresharedkeyauthenticator.h>

#include <QtCore/qbitarray.h>
#include <QtCore/qbytearray.h>
#include <QtCore/qelapsedtimer.h>
#include <QtCore/qlist.h>
#include <QtCore/qobject.h>

#include <memory>

QT_BEGIN_NAMESPACE

class QDtlsPrivateWolfSSL;
class QUdpSocket;

namespace dtlswolfssl {

/* wolfSSL drops a fragmented ClientHello before the cookie exchange, but
 * OpenSSL clients without a path MTU (macOS) fragment it. Reassemble it. */
class ClientHelloAssembler
{
public:
    enum Result {
        NotFragmented,
        Incomplete,
        Complete
    };

    Result add(const QByteArray &dgram, const QHostAddress &address,
               quint16 port, QByteArray *hello);
    void clear();

private:
    /* one per peer, bounded and expiring */
    struct Assembly
    {
        QHostAddress peerAddress;
        quint16 peerPort = 0;
        quint16 messageSeq = 0;
        QByteArray recordHeader;
        QByteArray body;
        QBitArray received;
        qsizetype missing = 0;
        QElapsedTimer age;
    };
    QList<Assembly> assemblies;
};

/* WOLFSSL plus datagram I/O, shared by QDtls and QDtlsClientVerifier.
 * ioRecv() returns the current datagram, each ioSend() writes one. */
class DtlsState final : public QTlsPrivate::WolfSSLCallbacks
{
public:
    DtlsState() = default;
    ~DtlsState() override;
    Q_DISABLE_COPY_MOVE(DtlsState)

    bool init(QDtlsBasePrivate *dtlsBase, QUdpSocket *socket,
              const QHostAddress &remote, quint16 port,
              const QByteArray &receivedMessage);
    void resetConnection(); /* keeps the context */
    void reset();

    int ioRecv(char *buf, int size) override;
    int ioSend(const char *buf, int size) override;
    int verifyCertificate(int preverify,
                          WOLFSSL_X509_STORE_CTX *store) override;
    unsigned pskClientTlsCallback(const char *hint, char *identity,
                                  unsigned maxIdentityLen, unsigned char *psk,
                                  unsigned maxPskLen) override;
    unsigned pskServerTlsCallback(const char *identity, unsigned char *psk,
                                  unsigned maxPskLen) override;

    void setLinkMtu(QDtlsBasePrivate *dtlsBase, bool handshakeDone);
    void setMtu(int newMtu);

    struct CertificateError
    {
        int code = 0;
        int depth = 0;
    };

    std::shared_ptr<QSslContext> tlsContext;
    WOLFSSL *ssl = nullptr;

    QByteArray dgram;
    QUdpSocket *udpSocket = nullptr;
    QHostAddress remoteAddress;
    quint16 remotePort = 0;

    QList<CertificateError> certificateErrors;
    int mtu = 0;

    /* replaying a ClientHello already verified by the cookie verifier */
    bool writeSuppressed = false;
    bool writeFailed = false;
    bool cookieVerifier = false;

    QDtlsPrivateWolfSSL *dtlsPrivate = nullptr;

private:
    bool initTls(QDtlsBasePrivate *dtlsBase);
    void setPeer(const QHostAddress &remote, quint16 port);
};

} /* namespace dtlswolfssl */

/* dominance warning is intended, as in the OpenSSL backend */
QT_WARNING_PUSH
QT_WARNING_DISABLE_MSVC(4250)

class QDtlsClientVerifierWolfSSL : public QTlsPrivate::DtlsCookieVerifier,
                                   public QDtlsBasePrivate
{
public:
    QDtlsClientVerifierWolfSSL();

    void setConfiguration(const QSslConfiguration &configuration) override;

    bool verifyClient(QUdpSocket *socket, const QByteArray &dgram,
                      const QHostAddress &address, quint16 port) override;
    QByteArray verifiedHello() const override;

private:
    dtlswolfssl::DtlsState dtls;
    dtlswolfssl::ClientHelloAssembler helloAssembler;
    QByteArray verifiedClientHello;
};

class QDtlsPrivateWolfSSL : public QTlsPrivate::DtlsCryptograph,
                            public QDtlsBasePrivate
{
public:
    QDtlsPrivateWolfSSL(QDtls *qObject, QSslSocket::SslMode mode);
    ~QDtlsPrivateWolfSSL() override;

private:
    QSslSocket::SslMode cryptographMode() const override;
    void setPeer(const QHostAddress &addr, quint16 port,
                 const QString &name) override;
    QHostAddress peerAddress() const override;
    quint16 peerPort() const override;
    void setPeerVerificationName(const QString &name) override;
    QString peerVerificationName() const override;

    void setDtlsMtuHint(quint16 mtu) override;
    quint16 dtlsMtuHint() const override;

    QDtls::HandshakeState state() const override;
    bool isConnectionEncrypted() const override;

    bool startHandshake(QUdpSocket *socket,
                        const QByteArray &datagram) override;
    bool continueHandshake(QUdpSocket *socket,
                           const QByteArray &datagram) override;
    bool resumeHandshake(QUdpSocket *socket) override;
    void abortHandshake(QUdpSocket *socket) override;
    bool handleTimeout(QUdpSocket *socket) override;
    void sendShutdownAlert(QUdpSocket *socket) override;

    QList<QSslError> peerVerificationErrors() const override;
    void ignoreVerificationErrors(
            const QList<QSslError> &errorsToIgnore) override;

    QSslCipher dtlsSessionCipher() const override;
    QSsl::SslProtocol dtlsSessionProtocol() const override;

    qint64 writeDatagramEncrypted(QUdpSocket *socket,
                                  const QByteArray &datagram) override;
    QByteArray decryptDatagram(QUdpSocket *socket,
                               const QByteArray &tlsdgram) override;

public:
    unsigned pskClientCallback(const char *hint, char *identity,
                               unsigned maxIdentityLen, unsigned char *psk,
                               unsigned maxPskLen);
    unsigned pskServerCallback(const char *identity, unsigned char *psk,
                               unsigned maxPskLen);

private:
    bool doHandshakeStep();
    bool verifyPeer();
    void storePeerCertificates();
    bool tlsErrorsWereIgnored() const;
    void fetchNegotiatedParameters();
    void reportTimeout();
    void startTimeout();
    void resetDtls();

    dtlswolfssl::DtlsState dtls;
    dtlswolfssl::ClientHelloAssembler helloAssembler;

    /* emits handshakeTimeout() after wolfSSL's retransmission delay */
    struct TimeoutHandler : QObject
    {
        void start(int timeoutMs);
        void stop();
        void timerEvent(QTimerEvent *event) override;

        int timerId = -1;
        QDtlsPrivateWolfSSL *dtlsConnection = nullptr;
    };

    QDtls *q = nullptr;
    QDtls::HandshakeState handshakeState = QDtls::HandshakeNotStarted;

    QList<QSslError> tlsErrors;
    QList<QSslError> tlsErrorsToIgnore;
    bool connectionEncrypted = false;
    /* lazy: QDtls may move to another thread */
    std::unique_ptr<TimeoutHandler> timeoutHandler;
    bool connectionWasShutdown = false;
    /* a pskRequired() slot may abort inside wolfSSL_connect/accept() */
    bool inNativeHandshake = false;
    bool resetDeferred = false;
    QSslPreSharedKeyAuthenticator pskAuthenticator;
    QByteArray identityHint;
};

QT_WARNING_POP

QT_END_NAMESPACE

#endif /* QDTLS_WOLFSSL_P_H */
