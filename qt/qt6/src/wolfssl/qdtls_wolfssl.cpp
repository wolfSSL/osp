/* qdtls_wolfssl.cpp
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

#include "qdtls_wolfssl_p.h"
#include "qtlsbackend_wolfssl_p.h"
#include "qx509_wolfssl_p.h"

#include <QtNetwork/private/qsslcertificate_p.h>

#include <QtNetwork/qudpsocket.h>

#include <QtCore/qdebug.h>
#include <QtCore/qscopedvaluerollback.h>

#include <algorithm>
#include <cstring>

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/random.h>

QT_BEGIN_NAMESPACE

using namespace Qt::StringLiterals;

namespace {

/* no hint and no path MTU, as the OpenSSL backend */
constexpr quint16 defaultMtu = 576;

/* MTU after the handshake: the hint is for the handshake only, and
 * wolfSSL refuses records larger than the MTU. */
constexpr quint16 maxRecordMtu = 16384;

/* RFC 6347, 4.1 and 4.2.2 */
constexpr qsizetype recordHeaderSize = 13;
constexpr qsizetype handshakeHeaderSize = 12;
constexpr uchar handshakeRecord = 22;
constexpr uchar clientHelloMessage = 1;

constexpr quint32 maxClientHelloSize = maxRecordMtu - handshakeHeaderSize;
constexpr qsizetype maxAssemblies = 16;
constexpr qint64 assemblyTimeoutMs = 10000;

quint32 readUint(const uchar *p, int size)
{
    quint32 value = 0;
    for (int i = 0; i < size; ++i)
        value = (value << 8) | p[i];
    return value;
}

void appendUint(QByteArray *data, quint32 value, int size)
{
    for (int i = size - 1; i >= 0; --i)
        data->append(char((value >> (8 * i)) & 0xff));
}

/* one per process, so the verifier and QDtls agree (as OpenSSL) */
QByteArray fallbackSecret()
{
    static const QByteArray secret = [] {
        QByteArray key(32, Qt::Uninitialized);
        WC_RNG rng;
        if (wc_InitRng(&rng) != 0)
            return QByteArray();
        const int ret = wc_RNG_GenerateBlock(
                &rng, reinterpret_cast<byte *>(key.data()),
                word32(key.size()));
        wc_FreeRng(&rng);
        return ret == 0 ? key : QByteArray();
    }();
    return secret;
}

/* only used in the cookie, which binds it to the peer */
QByteArray peerBytes(const QHostAddress &address, quint16 port)
{
    QByteArray data;
    data.append(reinterpret_cast<const char *>(&port), sizeof port);
    if (address.protocol() == QAbstractSocket::IPv6Protocol) {
        const Q_IPV6ADDR ipv6 = address.toIPv6Address();
        data.append(reinterpret_cast<const char *>(&ipv6), sizeof ipv6);
    } else {
        const quint32 ipv4 = address.toIPv4Address();
        data.append(reinterpret_cast<const char *>(&ipv4), sizeof ipv4);
    }
    return data;
}

bool isWantReadOrWrite(int error)
{
    return error == WOLFSSL_ERROR_WANT_READ
            || error == WOLFSSL_ERROR_WANT_WRITE;
}

extern "C" int q_wolfssl_dtls_hello_verified(WOLFSSL *, void *ctx)
{
    /* good cookie: stop here, the verifier has no certificate */
    *static_cast<bool *>(ctx) = true;
    return -1;
}

QString msgFunctionFailed(const char *function)
{
    /*: %1: Some function */
    return QDtls::tr("%1 failed").arg(QLatin1StringView(function));
}

} /* unnamed namespace */

namespace dtlswolfssl {

DtlsState::~DtlsState()
{
    /* the callbacks point to this object */
    reset();
}

bool DtlsState::init(QDtlsBasePrivate *dtlsBase, QUdpSocket *socket,
                     const QHostAddress &remote, quint16 port,
                     const QByteArray &receivedMessage)
{
    Q_ASSERT(dtlsBase);
    Q_ASSERT(socket);

    udpSocket = socket;
    if (!ssl && !initTls(dtlsBase))
        return false;

    dgram = receivedMessage;
    /* wolfSSL's receive buffer follows the MTU */
    if (dgram.size() > mtu)
        setMtu(int(qMin(dgram.size(), qsizetype(maxRecordMtu))));
    if (remote != remoteAddress || port != remotePort)
        setPeer(remote, port);
    return true;
}

void DtlsState::setPeer(const QHostAddress &remote, quint16 port)
{
    remoteAddress = remote;
    remotePort = port;
    QByteArray peer = peerBytes(remote, port);
    if (wolfSSL_dtls_set_peer(ssl, peer.data(), unsigned(peer.size()))
        != WOLFSSL_SUCCESS) {
        qCWarning(lcTlsBackendWolfSSL, "Could not set the DTLS peer");
    }
}

void DtlsState::resetConnection()
{
    if (ssl) {
        wolfSSL_free(ssl);
        ssl = nullptr;
    }
    dgram.clear();
    remoteAddress.clear();
    remotePort = 0;
    certificateErrors.clear();
    mtu = 0;
    writeSuppressed = false;
    writeFailed = false;
}

void DtlsState::reset()
{
    resetConnection();
    tlsContext.reset();
}

bool DtlsState::initTls(QDtlsBasePrivate *dtlsBase)
{
    if (dtlsBase->mode == QSslSocket::UnencryptedMode) {
        dtlsBase->setDtlsError(QDtlsError::TlsInitializationError,
                               QDtls::tr("Invalid SslMode, SslServerMode or "
                                         "SslClientMode expected"));
        return false;
    }

    const QSslConfiguration &configuration = dtlsBase->dtlsConfiguration;
    if (!QDtlsBasePrivate::isDtlsProtocol(configuration.protocol())) {
        dtlsBase->setDtlsError(QDtlsError::TlsInitializationError,
                               QDtls::tr("Invalid protocol version, DTLS "
                                         "protocol expected"));
        return false;
    }

    if (!tlsContext) {
        auto context = QSslContext::sharedFromConfiguration(
                dtlsBase->mode, configuration, false);
        if (context->error() != QSslError::NoError) {
            dtlsBase->setDtlsError(QDtlsError::TlsInitializationError,
                                   context->errorString());
            return false;
        }
        tlsContext = std::move(context);
    }

    ssl = tlsContext->createSsl();
    if (!ssl) {
        dtlsBase->setDtlsError(QDtlsError::TlsInitializationError,
                               msgFunctionFailed("wolfSSL_new"));
        return false;
    }

    WolfSSLCallbacks *callbacks = this;
    wolfSSL_SetIOReadCtx(ssl, callbacks);
    wolfSSL_SetIOWriteCtx(ssl, callbacks);
    wolfSSL_SetCertCbCtx(ssl, callbacks);

    /* else WANT_READ counts as a retransmission timeout */
    wolfSSL_dtls_set_using_nonblock(ssl, 1);

    wolfSSL_set_options(ssl, WOLFSSL_OP_NO_RENEGOTIATION);

    if (dtlsBase->mode == QSslSocket::SslServerMode) {
        if (cookieVerifier || configuration.dtlsCookieVerificationEnabled()) {
            /* wolfSSL: the cookie is always HMAC-SHA256;
             * GeneratorParameters::hash is not used. */
            const QByteArray &secret = dtlsBase->secret;
            if (secret.isEmpty()
                || wolfSSL_DTLS_SetCookieSecret(
                           ssl,
                           reinterpret_cast<const byte *>(secret.constData()),
                           word32(secret.size()))
                        != 0) {
                dtlsBase->setDtlsError(
                        QDtlsError::TlsInitializationError,
                        msgFunctionFailed("wolfSSL_DTLS_SetCookieSecret"));
                resetConnection();
                return false;
            }
        } else {
            wolfSSL_disable_cookie(ssl);
        }
    }

    setLinkMtu(dtlsBase, false);
    return true;
}

void DtlsState::setLinkMtu(QDtlsBasePrivate *dtlsBase, bool handshakeDone)
{
    Q_ASSERT(ssl);

    int linkMtu = maxRecordMtu;
    if (!handshakeDone) {
        linkMtu = dtlsBase->mtuHint;
        if (!linkMtu && udpSocket
            && udpSocket->state() == QAbstractSocket::ConnectedState) {
            const QVariant value = udpSocket->socketOption(
                    QAbstractSocket::PathMtuSocketOption);
            bool ok = false;
            if (value.isValid())
                linkMtu = value.toInt(&ok);
            if (!ok)
                linkMtu = 0;
        }
        if (linkMtu <= 0)
            linkMtu = defaultMtu;
        linkMtu = qMin(linkMtu, int(maxRecordMtu));
    }
    setMtu(linkMtu);
}

void DtlsState::setMtu(int newMtu)
{
    Q_ASSERT(ssl);
    if (wolfSSL_dtls_set_mtu(ssl, word16(newMtu)) == WOLFSSL_SUCCESS) {
        mtu = newMtu;
    } else {
        qCWarning(lcTlsBackendWolfSSL)
                << "Could not set the DTLS MTU to" << newMtu;
    }
}

int DtlsState::ioRecv(char *buf, int size)
{
    /* one whole datagram or nothing */
    if (dgram.isEmpty())
        return WOLFSSL_CBIO_ERR_WANT_READ;

    if (dgram.size() > size) {
        /* too large for wolfSSL's buffer: drop it as lost */
        qCDebug(lcTlsBackendWolfSSL) << "Dropped a datagram of" << dgram.size()
                                     << "bytes, larger than" << size;
        dgram.clear();
        return WOLFSSL_CBIO_ERR_WANT_READ;
    }

    const int n = int(dgram.size());
    std::memcpy(buf, dgram.constData(), size_t(n));
    dgram.clear();
    return n;
}

int DtlsState::ioSend(const char *buf, int size)
{
    if (writeSuppressed)
        return size;

    Q_ASSERT(udpSocket);
    const QByteArray datagram = QByteArray::fromRawData(buf, size);
    qint64 written = -1;
    if (udpSocket->state() == QAbstractSocket::ConnectedState)
        written = udpSocket->write(datagram);
    else
        written = udpSocket->writeDatagram(datagram, remoteAddress, remotePort);

    if (written < 0) {
        /* treat as lost; the flight is retransmitted */
        writeFailed = true;
    }
    return size;
}

int DtlsState::verifyCertificate(int preverify, WOLFSSL_X509_STORE_CTX *store)
{
    /* collect; checked after the handshake */
    if (preverify && store->error == 0)
        return 1;

    const CertificateError error{store->error, store->error_depth};
    const bool known = std::any_of(
            certificateErrors.cbegin(), certificateErrors.cend(),
            [&error](const CertificateError &e) {
                return e.code == error.code && e.depth == error.depth;
            });
    if (!known)
        certificateErrors.append(error);
    return 1;
}

unsigned DtlsState::pskClientTlsCallback(const char *hint, char *identity,
                                         unsigned maxIdentityLen,
                                         unsigned char *psk,
                                         unsigned maxPskLen)
{
    if (!dtlsPrivate)
        return 0;
    return dtlsPrivate->pskClientCallback(hint, identity, maxIdentityLen, psk,
                                          maxPskLen);
}

unsigned DtlsState::pskServerTlsCallback(const char *identity,
                                         unsigned char *psk,
                                         unsigned maxPskLen)
{
    if (!dtlsPrivate)
        return 0;
    return dtlsPrivate->pskServerCallback(identity, psk, maxPskLen);
}

ClientHelloAssembler::Result ClientHelloAssembler::add(
        const QByteArray &dgram, const QHostAddress &address, quint16 port,
        QByteArray *hello)
{
    Q_ASSERT(hello);

    /* any other record: pass the datagram on unchanged */
    struct Fragment
    {
        const uchar *record;
        quint32 length;
        quint16 seq;
        quint32 offset;
        quint32 size;
    };
    QList<Fragment> fragments;
    const auto *data = reinterpret_cast<const uchar *>(dgram.constData());
    qsizetype pos = 0;
    while (pos < dgram.size()) {
        if (dgram.size() - pos < recordHeaderSize + handshakeHeaderSize)
            return NotFragmented;
        const uchar *record = data + pos;
        const quint32 recordSize = readUint(record + 11, 2);
        const uchar *msg = record + recordHeaderSize;
        if (record[0] != handshakeRecord || readUint(record + 3, 2) != 0
            || recordSize > quint32(dgram.size() - pos - recordHeaderSize)
            || msg[0] != clientHelloMessage) {
            return NotFragmented;
        }
        Fragment f{record, readUint(msg + 1, 3), quint16(readUint(msg + 4, 2)),
                   readUint(msg + 6, 3), readUint(msg + 9, 3)};
        if (recordSize != handshakeHeaderSize + f.size
            || f.size == f.length || f.length > maxClientHelloSize
            || f.offset > f.length || f.size > f.length - f.offset) {
            return NotFragmented;
        }
        fragments.append(f);
        pos += recordHeaderSize + recordSize;
    }

    assemblies.removeIf([](const Assembly &a) {
        return a.age.hasExpired(assemblyTimeoutMs);
    });
    auto it = std::find_if(assemblies.begin(), assemblies.end(),
                           [&](const Assembly &a) {
                               return a.peerAddress == address
                                       && a.peerPort == port;
                           });
    if (it == assemblies.end()) {
        if (assemblies.size() >= maxAssemblies)
            assemblies.removeFirst();
        Assembly fresh;
        fresh.peerAddress = address;
        fresh.peerPort = port;
        assemblies.append(fresh);
        it = assemblies.end() - 1;
    }
    Assembly &a = *it;

    for (const Fragment &f : std::as_const(fragments)) {
        if (a.received.isEmpty() || f.seq != a.messageSeq
            || f.length != quint32(a.body.size())) {
            a.messageSeq = f.seq;
            a.body = QByteArray(qsizetype(f.length), '\0');
            a.received = QBitArray(qsizetype(f.length));
            a.missing = qsizetype(f.length);
            a.age.start();
        }
        const uchar *payload = f.record + recordHeaderSize
                + handshakeHeaderSize;
        std::memcpy(a.body.data() + f.offset, payload, f.size);
        for (quint32 i = f.offset; i < f.offset + f.size; ++i) {
            if (!a.received.testBit(qsizetype(i))) {
                a.received.setBit(qsizetype(i));
                --a.missing;
            }
        }
        /* wolfSSL answers with the record's sequence number */
        a.recordHeader = QByteArray(
                reinterpret_cast<const char *>(f.record),
                recordHeaderSize - 2);
    }
    if (a.missing > 0)
        return Incomplete;

    const quint32 length = quint32(a.body.size());
    QByteArray result = a.recordHeader;
    appendUint(&result, handshakeHeaderSize + length, 2);
    result.append(char(clientHelloMessage));
    appendUint(&result, length, 3);
    appendUint(&result, a.messageSeq, 2);
    appendUint(&result, 0, 3);
    appendUint(&result, length, 3);
    result.append(a.body);
    *hello = result;
    assemblies.erase(it);
    return Complete;
}

void ClientHelloAssembler::clear()
{
    assemblies.clear();
}

} /* namespace dtlswolfssl */

QDtlsClientVerifierWolfSSL::QDtlsClientVerifierWolfSSL()
    : QDtlsBasePrivate(QSslSocket::SslServerMode, fallbackSecret())
{
    dtls.cookieVerifier = true;
}

void QDtlsClientVerifierWolfSSL::setConfiguration(
        const QSslConfiguration &configuration)
{
    QDtlsBasePrivate::setConfiguration(configuration);
    dtls.reset();
}

bool QDtlsClientVerifierWolfSSL::verifyClient(QUdpSocket *socket,
                                              const QByteArray &dgram,
                                              const QHostAddress &address,
                                              quint16 port)
{
    Q_ASSERT(socket);
    Q_ASSERT(dgram.size());
    Q_ASSERT(!address.isNull());
    Q_ASSERT(port);

    clearDtlsError();
    verifiedClientHello.clear();

    QByteArray hello = dgram;
    if (helloAssembler.add(dgram, address, port, &hello)
        == dtlswolfssl::ClientHelloAssembler::Incomplete) {
        return false;
    }

    /* stateless: a new WOLFSSL for every datagram */
    dtls.resetConnection();
    if (!dtls.init(this, socket, address, port, hello))
        return false;
    if (secret.isEmpty()
        || wolfSSL_DTLS_SetCookieSecret(
                   dtls.ssl,
                   reinterpret_cast<const byte *>(secret.constData()),
                   word32(secret.size()))
                != 0) {
        setDtlsError(QDtlsError::TlsInitializationError,
                     msgFunctionFailed("wolfSSL_DTLS_SetCookieSecret"));
        dtls.resetConnection();
        return false;
    }

    /* only the cookie is checked, like DTLSv1_listen() */
    bool verified = false;
    wolfDTLS_SetChGoodCb(dtls.ssl, q_wolfssl_dtls_hello_verified, &verified);
    wolfSSL_accept(dtls.ssl);
    const bool writeFailed = dtls.writeFailed;
    dtls.resetConnection();

    if (writeFailed) {
        setDtlsError(QDtlsError::UnderlyingSocketError,
                     socket->errorString());
        return false;
    }
    if (verified) {
        verifiedClientHello = hello;
        return true;
    }
    /* ignored without an error, as the OpenSSL backend */
    return false;
}

QByteArray QDtlsClientVerifierWolfSSL::verifiedHello() const
{
    return verifiedClientHello;
}

void QDtlsPrivateWolfSSL::TimeoutHandler::start(int timeoutMs)
{
    stop();
    timerId = startTimer(timeoutMs > 0 ? timeoutMs : 1000, Qt::PreciseTimer);
}

void QDtlsPrivateWolfSSL::TimeoutHandler::stop()
{
    if (timerId != -1) {
        killTimer(timerId);
        timerId = -1;
    }
}

void QDtlsPrivateWolfSSL::TimeoutHandler::timerEvent(QTimerEvent *event)
{
    Q_UNUSED(event);
    Q_ASSERT(timerId != -1);

    killTimer(timerId);
    timerId = -1;

    Q_ASSERT(dtlsConnection);
    dtlsConnection->reportTimeout();
}

QDtlsPrivateWolfSSL::QDtlsPrivateWolfSSL(QDtls *qObject,
                                         QSslSocket::SslMode side)
    : QDtlsBasePrivate(side, fallbackSecret()), q(qObject)
{
    Q_ASSERT(qObject);
    dtls.dtlsPrivate = this;
}

QDtlsPrivateWolfSSL::~QDtlsPrivateWolfSSL() = default;

QSslSocket::SslMode QDtlsPrivateWolfSSL::cryptographMode() const
{
    return mode;
}

void QDtlsPrivateWolfSSL::setPeer(const QHostAddress &addr, quint16 port,
                                  const QString &name)
{
    remoteAddress = addr;
    remotePort = port;
    peerVfyName = name;
}

QHostAddress QDtlsPrivateWolfSSL::peerAddress() const
{
    return remoteAddress;
}

quint16 QDtlsPrivateWolfSSL::peerPort() const
{
    return remotePort;
}

void QDtlsPrivateWolfSSL::setPeerVerificationName(const QString &name)
{
    peerVfyName = name;
}

QString QDtlsPrivateWolfSSL::peerVerificationName() const
{
    return peerVfyName;
}

void QDtlsPrivateWolfSSL::setDtlsMtuHint(quint16 mtu)
{
    mtuHint = mtu;
}

quint16 QDtlsPrivateWolfSSL::dtlsMtuHint() const
{
    return mtuHint;
}

QDtls::HandshakeState QDtlsPrivateWolfSSL::state() const
{
    return handshakeState;
}

bool QDtlsPrivateWolfSSL::isConnectionEncrypted() const
{
    return connectionEncrypted;
}

bool QDtlsPrivateWolfSSL::startHandshake(QUdpSocket *socket,
                                         const QByteArray &dgram)
{
    Q_ASSERT(socket);
    Q_ASSERT(handshakeState == QDtls::HandshakeNotStarted);

    connectionWasShutdown = false;
    clearDtlsError();
    connectionEncrypted = false;

    QByteArray hello = dgram;
    if (mode == QSslSocket::SslServerMode
        && helloAssembler.add(dgram, remoteAddress, remotePort, &hello)
                == dtlswolfssl::ClientHelloAssembler::Incomplete) {
        handshakeState = QDtls::HandshakeInProgress;
        dtls.certificateErrors.clear();
        tlsErrors.clear();
        return true;
    }

    if (!dtls.init(this, socket, remoteAddress, remotePort, hello))
        return false;

    if (mode == QSslSocket::SslServerMode
        && dtlsConfiguration.dtlsCookieVerificationEnabled()) {
        /* verified by QDtlsClientVerifier: check again, send nothing */
        dtls.writeSuppressed = true;
        const int ret = wolfDTLS_accept_stateless(dtls.ssl);
        dtls.writeSuppressed = false;
        if (ret != WOLFSSL_SUCCESS) {
            setDtlsError(QDtlsError::TlsFatalError,
                         QDtls::tr("Cannot start the handshake, verified "
                                   "client hello expected"));
            dtls.reset();
            return false;
        }
        dtls.dgram.clear();
    }

    handshakeState = QDtls::HandshakeInProgress;
    dtls.certificateErrors.clear();
    tlsErrors.clear();

    return doHandshakeStep();
}

bool QDtlsPrivateWolfSSL::continueHandshake(QUdpSocket *socket,
                                            const QByteArray &dgram)
{
    Q_ASSERT(socket);
    Q_ASSERT(handshakeState == QDtls::HandshakeInProgress);

    clearDtlsError();

    QByteArray message = dgram;
    if (mode == QSslSocket::SslServerMode
        && helloAssembler.add(dgram, remoteAddress, remotePort, &message)
                == dtlswolfssl::ClientHelloAssembler::Incomplete) {
        return true;
    }

    if (timeoutHandler)
        timeoutHandler->stop();

    if (!dtls.init(this, socket, remoteAddress, remotePort, message))
        return false;

    return doHandshakeStep();
}

bool QDtlsPrivateWolfSSL::doHandshakeStep()
{
    Q_ASSERT(dtls.ssl);

    /* the path carries the peer's datagram size */
    if (dtls.dgram.size() > dtls.mtu)
        dtls.setMtu(int(qMin(dtls.dgram.size(), qsizetype(maxRecordMtu))));

    dtls.writeFailed = false;
    int result;
    {
        const QScopedValueRollback<bool> inHandshake(inNativeHandshake, true);
        result = mode == QSslSocket::SslServerMode ? wolfSSL_accept(dtls.ssl)
                                                   : wolfSSL_connect(dtls.ssl);
    }

    if (resetDeferred) {
        resetDeferred = false;
        dtls.reset();
        return false;
    }

    if (result != WOLFSSL_SUCCESS) {
        const int error = wolfSSL_get_error(dtls.ssl, result);
        if (isWantReadOrWrite(error)) {
            startTimeout();
            return true;
        }

        storePeerCertificates();
        setDtlsError(QDtlsError::TlsFatalError,
                     QDtls::tr("Error during SSL handshake: %1")
                             .arg(QTlsBackendWolfSSL::errorString(error)));
        dtls.reset();
        handshakeState = QDtls::HandshakeNotStarted;
        return false;
    }

    if (timeoutHandler)
        timeoutHandler->stop();

    storePeerCertificates();
    fetchNegotiatedParameters();
    dtls.setLinkMtu(this, true);

    const bool doVerifyPeer
            = dtlsConfiguration.peerVerifyMode() == QSslSocket::VerifyPeer
            || (dtlsConfiguration.peerVerifyMode()
                        == QSslSocket::AutoVerifyPeer
                && mode == QSslSocket::SslClientMode);

    if (!doVerifyPeer || verifyPeer() || tlsErrorsWereIgnored()) {
        connectionEncrypted = true;
        handshakeState = QDtls::HandshakeComplete;
        return true;
    }

    /* our Finished is out; abortHandshake() sends close_notify */
    setDtlsError(QDtlsError::PeerVerificationError,
                 QDtls::tr("Peer verification failed"));
    handshakeState = QDtls::PeerVerificationFailed;
    return false;
}

void QDtlsPrivateWolfSSL::startTimeout()
{
    if (!timeoutHandler) {
        timeoutHandler = std::make_unique<TimeoutHandler>();
        timeoutHandler->dtlsConnection = this;
    }
    timeoutHandler->start(wolfSSL_dtls_get_current_timeout(dtls.ssl) * 1000);
}

bool QDtlsPrivateWolfSSL::handleTimeout(QUdpSocket *socket)
{
    Q_ASSERT(socket);
    Q_ASSERT(dtls.ssl);

    clearDtlsError();
    dtls.udpSocket = socket;

    /* fails after wolfSSL's maximum timeout (64 s) */
    if (wolfSSL_dtls_got_timeout(dtls.ssl) != WOLFSSL_SUCCESS) {
        const int error = wolfSSL_get_error(dtls.ssl, WOLFSSL_FATAL_ERROR);
        setDtlsError(QDtlsError::TlsFatalError,
                     QDtls::tr("Error during SSL handshake: %1")
                             .arg(QTlsBackendWolfSSL::errorString(error)));
        return false;
    }

    startTimeout();
    return true;
}

bool QDtlsPrivateWolfSSL::resumeHandshake(QUdpSocket *socket)
{
    Q_UNUSED(socket);
    Q_ASSERT(socket);
    Q_ASSERT(handshakeState == QDtls::PeerVerificationFailed);

    clearDtlsError();

    if (tlsErrorsWereIgnored()) {
        handshakeState = QDtls::HandshakeComplete;
        connectionEncrypted = true;
        tlsErrors.clear();
        tlsErrorsToIgnore.clear();
        return true;
    }

    return false;
}

void QDtlsPrivateWolfSSL::abortHandshake(QUdpSocket *socket)
{
    Q_ASSERT(socket);
    Q_ASSERT(handshakeState == QDtls::PeerVerificationFailed
             || handshakeState == QDtls::HandshakeInProgress);

    clearDtlsError();

    if (handshakeState == QDtls::PeerVerificationFailed) {
        connectionEncrypted = true;
        sendShutdownAlert(socket);
    } else {
        resetDtls();
    }
}

void QDtlsPrivateWolfSSL::sendShutdownAlert(QUdpSocket *socket)
{
    Q_ASSERT(socket);

    clearDtlsError();

    if (connectionEncrypted && !connectionWasShutdown && dtls.ssl) {
        dtls.udpSocket = socket;
        wolfSSL_shutdown(dtls.ssl);
    }

    resetDtls();
}

QList<QSslError> QDtlsPrivateWolfSSL::peerVerificationErrors() const
{
    return tlsErrors;
}

void QDtlsPrivateWolfSSL::ignoreVerificationErrors(
        const QList<QSslError> &errorsToIgnore)
{
    tlsErrorsToIgnore = errorsToIgnore;
}

QSslCipher QDtlsPrivateWolfSSL::dtlsSessionCipher() const
{
    return sessionCipher;
}

QSsl::SslProtocol QDtlsPrivateWolfSSL::dtlsSessionProtocol() const
{
    return sessionProtocol;
}

qint64 QDtlsPrivateWolfSSL::writeDatagramEncrypted(QUdpSocket *socket,
                                                   const QByteArray &dgram)
{
    Q_ASSERT(socket);
    Q_ASSERT(dtls.ssl);
    Q_ASSERT(connectionEncrypted);

    clearDtlsError();

    dtls.udpSocket = socket;
    dtls.writeFailed = false;
    const int written = wolfSSL_write(dtls.ssl, dgram.constData(),
                                      int(dgram.size()));
    if (dtls.writeFailed) {
        setDtlsError(QDtlsError::UnderlyingSocketError,
                     socket->errorString());
        return -1;
    }
    if (written > 0)
        return written;

    const int error = wolfSSL_get_error(dtls.ssl, written);
    switch (error) {
    case WOLFSSL_ERROR_WANT_READ:
    case WOLFSSL_ERROR_WANT_WRITE:
        break;
    case WOLFSSL_ERROR_ZERO_RETURN:
        connectionWasShutdown = true;
        setDtlsError(QDtlsError::TlsFatalError,
                     QDtls::tr("The DTLS connection has been closed"));
        handshakeState = QDtls::HandshakeNotStarted;
        dtls.reset();
        break;
    default:
        /* e.g. DTLS_SIZE_ERROR; the connection stays usable */
        setDtlsError(QDtlsError::TlsFatalError,
                     QDtls::tr("Error while writing: %1")
                             .arg(QTlsBackendWolfSSL::errorString(error)));
        break;
    }
    return -1;
}

QByteArray QDtlsPrivateWolfSSL::decryptDatagram(QUdpSocket *socket,
                                                const QByteArray &tlsdgram)
{
    Q_ASSERT(socket);
    Q_ASSERT(tlsdgram.size());
    Q_ASSERT(dtls.ssl);
    Q_ASSERT(connectionEncrypted);

    dtls.dgram = tlsdgram;
    dtls.udpSocket = socket;

    clearDtlsError();

    QByteArray dgram(tlsdgram.size(), Qt::Uninitialized);
    const int read = wolfSSL_read(dtls.ssl, dgram.data(), int(dgram.size()));
    if (read > 0) {
        dgram.resize(read);
        return dgram;
    }
    dgram.clear();

    const int error = wolfSSL_get_error(dtls.ssl, read);
    switch (error) {
    case WOLFSSL_ERROR_WANT_READ:
    case WOLFSSL_ERROR_WANT_WRITE:
        return dgram;
    case WOLFSSL_ERROR_ZERO_RETURN:
        connectionWasShutdown = true;
        setDtlsError(QDtlsError::RemoteClosedConnectionError,
                     QDtls::tr("The DTLS connection has been shutdown"));
        dtls.reset();
        connectionEncrypted = false;
        handshakeState = QDtls::HandshakeNotStarted;
        return dgram;
    default:
        setDtlsError(QDtlsError::TlsNonFatalError,
                     QDtls::tr("Error while reading: %1")
                             .arg(QTlsBackendWolfSSL::errorString(error)));
        return dgram;
    }
}

unsigned QDtlsPrivateWolfSSL::pskClientCallback(const char *hint,
                                                char *identity,
                                                unsigned maxIdentityLen,
                                                unsigned char *psk,
                                                unsigned maxPskLen)
{
    {
        QSslPreSharedKeyAuthenticator authenticator;
        if (hint) {
            identityHint.clear();
            identityHint.append(hint);
        }
        QTlsBackend::setupClientPskAuth(
                &authenticator, hint ? identityHint.constData() : nullptr,
                hint ? int(std::strlen(hint)) : 0, maxIdentityLen, maxPskLen);
        pskAuthenticator.swap(authenticator);
    }

    emit q->pskRequired(&pskAuthenticator);

    if (pskAuthenticator.preSharedKey().isEmpty())
        return 0;

    const int identityLength
            = qMin(pskAuthenticator.identity().size(),
                   pskAuthenticator.maximumIdentityLength());
    std::memcpy(identity, pskAuthenticator.identity().constData(),
                identityLength);
    identity[identityLength] = 0;

    const int pskLength
            = qMin(pskAuthenticator.preSharedKey().size(),
                   pskAuthenticator.maximumPreSharedKeyLength());
    std::memcpy(psk, pskAuthenticator.preSharedKey().constData(), pskLength);
    return unsigned(pskLength);
}

unsigned QDtlsPrivateWolfSSL::pskServerCallback(const char *identity,
                                                unsigned char *psk,
                                                unsigned maxPskLen)
{
    {
        QSslPreSharedKeyAuthenticator authenticator;
        QTlsBackend::setupServerPskAuth(
                &authenticator, identity,
                dtlsConfiguration.preSharedKeyIdentityHint(), maxPskLen);
        pskAuthenticator.swap(authenticator);
    }

    emit q->pskRequired(&pskAuthenticator);

    if (pskAuthenticator.preSharedKey().isEmpty())
        return 0;

    const int pskLength
            = qMin(pskAuthenticator.preSharedKey().size(),
                   pskAuthenticator.maximumPreSharedKeyLength());
    std::memcpy(psk, pskAuthenticator.preSharedKey().constData(), pskLength);
    return unsigned(pskLength);
}

bool QDtlsPrivateWolfSSL::verifyPeer()
{
    using QTlsPrivate::X509CertificateWolfSSL;

    QList<QSslError> errors;

    const auto peerCertificateChain = dtlsConfiguration.peerCertificateChain();

    QList<QSslError> chainErrors;
    for (const auto &error : std::as_const(dtls.certificateErrors)) {
        const QSslError sslError(
                X509CertificateWolfSSL::sslErrorFromWolfSSL(
                        error.code, error.depth, peerCertificateChain),
                peerCertificateChain.value(error.depth));
        if (!chainErrors.contains(sslError))
            chainErrors << sslError;
    }
    X509CertificateWolfSSL::addValidityErrors(&chainErrors);

    for (const QSslCertificate &cert : peerCertificateChain) {
        if (QSslCertificatePrivate::isBlacklisted(cert))
            errors << QSslError(QSslError::CertificateBlacklisted, cert);
    }

    const QSslCertificate peerCertificate = dtlsConfiguration.peerCertificate();
    if (peerCertificate.isNull()) {
        errors << QSslError(QSslError::NoPeerCertificate);
    } else if (mode == QSslSocket::SslClientMode) {
        QString name = peerVfyName;
        if (name.isEmpty()) {
            Q_ASSERT(dtls.udpSocket);
            name = dtls.udpSocket->peerName();
        }
        if (!QTlsPrivate::TlsCryptograph::isMatchingHostname(peerCertificate,
                                                             name)) {
            errors << QSslError(QSslError::HostNameMismatch, peerCertificate);
        }
    }

    errors << chainErrors;
    tlsErrors = errors;
    return tlsErrors.isEmpty();
}

void QDtlsPrivateWolfSSL::storePeerCertificates()
{
    if (!dtls.ssl)
        return;

    /* needs --enable-sessioncerts */
    QList<QSslCertificate> chain;
    if (WOLFSSL_X509_CHAIN *peerChain = wolfSSL_get_peer_chain(dtls.ssl)) {
        const int count = wolfSSL_get_chain_count(peerChain);
        chain.reserve(count);
        for (int i = 0; i < count; ++i) {
            const unsigned char *der = wolfSSL_get_chain_cert(peerChain, i);
            const int length = wolfSSL_get_chain_length(peerChain, i);
            if (!der || length <= 0)
                continue;
            QSslCertificate certificate(
                    QByteArray(reinterpret_cast<const char *>(der), length),
                    QSsl::Der);
            if (!certificate.isNull())
                chain.append(certificate);
        }
    }

    QTlsBackend::storePeerCertificate(dtlsConfiguration, chain.value(0));
    QTlsBackend::storePeerCertificateChain(dtlsConfiguration, chain);
}

bool QDtlsPrivateWolfSSL::tlsErrorsWereIgnored() const
{
    for (const QSslError &error : tlsErrors) {
        if (!tlsErrorsToIgnore.contains(error))
            return false;
    }

    return !tlsErrorsToIgnore.empty();
}

void QDtlsPrivateWolfSSL::fetchNegotiatedParameters()
{
    Q_ASSERT(dtls.ssl);

    const char *name = wolfSSL_get_cipher_name(dtls.ssl);
    sessionCipher = name ? QTlsBackendWolfSSL::ciphersuiteFromName(
                                   QLatin1StringView(name))
                         : QSslCipher();

    switch (wolfSSL_GetVersion(dtls.ssl)) {
    case WOLFSSL_DTLSV1_2:
        sessionProtocol = QSsl::DtlsV1_2;
        break;
    default:
        qCWarning(lcTlsBackendWolfSSL, "Unknown DTLS protocol version");
        sessionProtocol = QSsl::UnknownProtocol;
        break;
    }
}

void QDtlsPrivateWolfSSL::reportTimeout()
{
    emit q->handshakeTimeout();
}

void QDtlsPrivateWolfSSL::resetDtls()
{
    if (timeoutHandler)
        timeoutHandler->stop();
    if (inNativeHandshake)
        resetDeferred = true; /* see doHandshakeStep() */
    else
        dtls.reset();
    helloAssembler.clear();
    connectionEncrypted = false;
    tlsErrors.clear();
    tlsErrorsToIgnore.clear();
    QTlsBackend::clearPeerCertificates(dtlsConfiguration);
    connectionWasShutdown = false;
    handshakeState = QDtls::HandshakeNotStarted;
    sessionCipher = {};
    sessionProtocol = QSsl::UnknownProtocol;
}

QT_END_NAMESPACE
