/* qtls_wolfssl.cpp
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

#include "qtls_wolfssl_p.h"
#include "qsslcontext_wolfssl_p.h"
#include "qtlsbackend_wolfssl_p.h"
#include "qx509_wolfssl_p.h"

#include <QtNetwork/private/qsslcertificate_p.h>
#include <QtNetwork/private/qsslsocket_p.h>

#include <QtNetwork/qhostaddress.h>
#include <QtNetwork/qsslpresharedkeyauthenticator.h>
#include <QtNetwork/qtcpsocket.h>

#include <QtCore/qscopedvaluerollback.h>
#include <QtCore/qurl.h>

#include <algorithm>
#include <cstring>

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

QT_BEGIN_NAMESPACE

using namespace Qt::StringLiterals;

namespace QTlsPrivate {

namespace {

using ScopedBool = QScopedValueRollback<bool>;

/* largest TLS record payload */
constexpr int readChunkSize = 16384;

bool isWantReadOrWrite(int error)
{
    return error == WOLFSSL_ERROR_WANT_READ
            || error == WOLFSSL_ERROR_WANT_WRITE;
}

} /* unnamed namespace */

TlsCryptographWolfSSL::TlsCryptographWolfSSL() = default;

TlsCryptographWolfSSL::~TlsCryptographWolfSSL()
{
    /* the callbacks point to this object */
    destroySsl();
}

void TlsCryptographWolfSSL::init(QSslSocket *qObj, QSslSocketPrivate *dObj)
{
    Q_ASSERT(qObj);
    Q_ASSERT(dObj);
    q = qObj;
    d = dObj;

    /* keep a context from checkSettingSslContext() */
    reset();
}

void TlsCryptographWolfSSL::freeSsl()
{
    if (inNativeHandshake) {
        sslFreeDeferred = ssl != nullptr;
        return;
    }
    if (ssl) {
        wolfSSL_free(ssl);
        ssl = nullptr;
    }
}

bool TlsCryptographWolfSSL::finishDeferredFree()
{
    if (!sslFreeDeferred && !contextResetDeferred)
        return false;
    if (sslFreeDeferred) {
        sslFreeDeferred = false;
        freeSsl();
    }
    if (contextResetDeferred) {
        contextResetDeferred = false;
        sslContextPointer.reset();
        sslContextIsShared = false;
    }
    return true;
}

void TlsCryptographWolfSSL::reset()
{
    freeSsl();
    handshakeState = HandshakeState::Initial;
    certificateErrors.clear();
    sslErrors.clear();
    ioClosed = false;
    pendingSocketError = false;
    pendingNewSessionTicket = false;
    tls13Psk = {};
    drainingOnDisconnect = false;
    shutdown = false;
    closeNotifyReceived = false;
    fatalErrorDetected = false;
}

void TlsCryptographWolfSSL::destroySsl()
{
    freeSsl();
    if (inNativeHandshake) {
        /* the PSK callbacks still use the context */
        contextResetDeferred = true;
        return;
    }
    sslContextPointer.reset();
    sslContextIsShared = false;
}

void TlsCryptographWolfSSL::checkSettingSslContext(
        std::shared_ptr<QSslContext> tlsContext)
{
    if (!sslContextPointer) {
        sslContextPointer = std::move(tlsContext);
        sslContextIsShared = sslContextPointer != nullptr;
    }
}

std::shared_ptr<QSslContext> TlsCryptographWolfSSL::sslContext() const
{
    return sslContextPointer;
}

QList<QSslError> TlsCryptographWolfSSL::tlsErrors() const
{
    return sslErrors;
}

void TlsCryptographWolfSSL::startClientEncryption()
{
    Q_ASSERT(q);
    if (q->isEncrypted())
        return;
    reset();
    if (!initSsl())
        return;
    handshakeState = HandshakeState::InProgress;
    transmit();
}

void TlsCryptographWolfSSL::startServerEncryption()
{
    Q_ASSERT(q);
    if (q->isEncrypted())
        return;
    reset();
    if (!initSsl())
        return;
    handshakeState = HandshakeState::InProgress;
    transmit();
}

bool TlsCryptographWolfSSL::initSsl()
{
    Q_ASSERT(q);
    Q_ASSERT(d);

    const auto mode = d->tlsMode();
    const auto configuration = q->sslConfiguration();

    /* rebuild a context left over from an earlier connection */
    if (sslContextPointer
        && (!sslContextIsShared || sslContextPointer->mode() != mode)) {
        sslContextPointer.reset();
        sslContextIsShared = false;
    }
    if (!sslContextPointer) {
        sslContextPointer = QSslContext::sharedFromConfiguration(
                mode, configuration, d->isRootsOnDemandAllowed());
    }

    if (sslContextPointer->error() != QSslError::NoError) {
        setErrorAndEmit(d, QAbstractSocket::SslInvalidUserDataError,
                        sslContextPointer->errorString());
        sslContextPointer.reset();
        return false;
    }

    ssl = sslContextPointer->createSsl();
    if (!ssl) {
        setErrorAndEmit(
                d, QAbstractSocket::SslInternalError,
                QSslSocket::tr("Error creating SSL session, %1")
                        .arg(QTlsBackendWolfSSL::errorString(MEMORY_E)));
        return false;
    }

    /* other callbacks find it through wolfSSL_GetIOReadCtx() */
    WolfSSLCallbacks *callbacks = this;
    wolfSSL_SetIOReadCtx(ssl, callbacks);
    wolfSSL_SetIOWriteCtx(ssl, callbacks);
    wolfSSL_SetCertCbCtx(ssl, callbacks);

    const bool tls12Possible = configuration.protocol() != QSsl::TlsV1_3
            && configuration.protocol() != QSsl::TlsV1_3OrLater;
    if (tls12Possible) {
        /* send RFC 5746, but refuse renegotiation */
#ifdef HAVE_SECURE_RENEGOTIATION
        if (mode == QSslSocket::SslClientMode)
            wolfSSL_UseSecureRenegotiation(ssl);
#endif
        wolfSSL_set_options(ssl, WOLFSSL_OP_NO_RENEGOTIATION);
    }

    if (mode == QSslSocket::SslClientMode) {
        /* RFC 6066: ACE host name, no trailing dot, no IP address */
        const auto verificationPeerName = d->verificationName();
        QString tlsHostName = verificationPeerName.isEmpty()
                ? q->peerName()
                : verificationPeerName;
        if (tlsHostName.isEmpty())
            tlsHostName = d->tlsHostName();
        QByteArray ace = QUrl::toAce(tlsHostName);
        if (!ace.isEmpty() && !QHostAddress().setAddress(tlsHostName)
            && !configuration.testSslOption(
                    QSsl::SslOptionDisableServerNameIndication)) {
            if (ace.endsWith('.'))
                ace.chop(1);
            if (wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, ace.constData(),
                               quint16(ace.size())) != WOLFSSL_SUCCESS) {
                qCWarning(lcTlsBackendWolfSSL,
                          "Could not set the Server Name Indication extension");
            }
        }
    }

#ifdef HAVE_ALPN
    /* wolfSSL: no ALPN select callback without OPENSSL_ALL; a server
     * passes its list and wolfSSL picks the match (ALPN_find_match). */
    QByteArray alpnList;
    const auto protocols = configuration.allowedNextProtocols();
    for (const QByteArray &protocol : protocols) {
        if (protocol.isEmpty() || protocol.size() > 255
            || protocol.contains(',')) {
            qCWarning(lcTlsBackendWolfSSL)
                    << "ALPN protocol" << protocol << "is ignored";
            continue;
        }
        if (!alpnList.isEmpty())
            alpnList.append(',');
        alpnList.append(protocol);
    }
    if (!alpnList.isEmpty()
        && wolfSSL_UseALPN(ssl, alpnList.data(), word32(alpnList.size()),
                           WOLFSSL_ALPN_CONTINUE_ON_MISMATCH)
                != WOLFSSL_SUCCESS) {
        qCWarning(lcTlsBackendWolfSSL, "Could not set the ALPN extension");
    }
#endif /* HAVE_ALPN */

    return true;
}

bool TlsCryptographWolfSSL::readThrottled() const
{
    const qint64 max = d->maxReadBufferSize();
    if (handshakeState != HandshakeState::Done || drainingOnDisconnect
        || max <= 0) {
        return false;
    }
    /* readDecrypted() has reserved space in the buffer */
    const qint64 buffered = bufferedBeforeRead >= 0 ? bufferedBeforeRead
                                                    : d->tlsBuffer().size();
    return buffered >= max;
}

int TlsCryptographWolfSSL::ioRecv(char *buf, int size)
{
    QTcpSocket *plainSocket = d->plainTcpSocket();
    Q_ASSERT(plainSocket);

    if (readThrottled())
        return WOLFSSL_CBIO_ERR_WANT_READ;

    const qint64 n = plainSocket->read(buf, size);
    if (n > 0)
        return int(n);
    if (n < 0 || plainSocket->state() == QAbstractSocket::UnconnectedState) {
        ioClosed = true;
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    }
    /* 0 would make wolfSSL call again */
    return WOLFSSL_CBIO_ERR_WANT_READ;
}

int TlsCryptographWolfSSL::ioSend(const char *buf, int size)
{
    QTcpSocket *plainSocket = d->plainTcpSocket();
    Q_ASSERT(plainSocket);

    if (!plainSocket->isValid()
        || plainSocket->openMode() == QIODevice::NotOpen) {
        ioClosed = true;
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    }
    /* QTcpSocket buffers everything, no WANT_WRITE */
    const qint64 n = plainSocket->write(buf, size);
    if (n < 0) {
        pendingSocketError = true;
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    return int(n);
}

int TlsCryptographWolfSSL::verifyCertificate(int preverify,
                                             WOLFSSL_X509_STORE_CTX *store)
{
    /* WOLFSSL_ALWAYS_VERIFY_CB: also called on success */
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

    switch (verifyMode) {
    case VerifyMode::Collect:
        return 1; /* checked in verifyPeer() */
    case VerifyMode::Interrupt:
        return 0;
    }
    Q_UNREACHABLE_RETURN(1);
}

int TlsCryptographWolfSSL::handleNewSession(WOLFSSL_SESSION *session)
{
    /* TLS 1.3 tickets only; TLS 1.2 is cached in finishHandshake() */
    if (!q || !d || !session || !ssl)
        return 0;
    if (wolfSSL_GetVersion(ssl) != WOLFSSL_TLSV1_3)
        return 0;

    const auto configuration = q->sslConfiguration();
    if (configuration.testSslOption(QSsl::SslOptionDisableSessionPersistence))
        return 0;

    if (sslContextPointer
        && !configuration.testSslOption(QSsl::SslOptionDisableSessionSharing)) {
        sslContextPointer->cacheSession(session);
        if (!sslContextPointer->sessionASN1().isEmpty()) {
            QTlsBackend::setSessionAsn1(d, sslContextPointer->sessionASN1());
            QTlsBackend::setSessionLifetimeHint(
                    d, sslContextPointer->sessionTicketLifeTimeHint());
        }
    } else {
        const int size = wolfSSL_i2d_SSL_SESSION(session, nullptr);
        if (size <= 0)
            return 0;
        QByteArray asn1(size, Qt::Uninitialized);
        auto *data = reinterpret_cast<unsigned char *>(asn1.data());
        if (wolfSSL_i2d_SSL_SESSION(session, &data) != size)
            return 0;
        QTlsBackend::setSessionAsn1(d, asn1);
        QTlsBackend::setSessionLifetimeHint(
                d, int(wolfSSL_SESSION_get_ticket_lifetime_hint(session)));
    }

    /* emitted after wolfSSL_read() returns */
    pendingNewSessionTicket = true;
    return 0;
}

unsigned TlsCryptographWolfSSL::pskClientTlsCallback(const char *hint,
                                                     char *identity,
                                                     unsigned maxIdentityLen,
                                                     unsigned char *psk,
                                                     unsigned maxPskLen)
{
    Q_ASSERT(q);

    QSslPreSharedKeyAuthenticator authenticator;
    const int hintLength = hint ? int(std::strlen(hint)) : 0;
    QTlsBackend::setupClientPskAuth(&authenticator, hint, hintLength,
                                    maxIdentityLen, maxPskLen);
    emit q->preSharedKeyAuthenticationRequired(&authenticator);

    if (authenticator.preSharedKey().isEmpty())
        return 0;

    const int identityLength = qMin(authenticator.identity().size(),
                                    authenticator.maximumIdentityLength());
    std::memcpy(identity, authenticator.identity().constData(), identityLength);
    identity[identityLength] = 0;

    const int pskLength = qMin(authenticator.preSharedKey().size(),
                               authenticator.maximumPreSharedKeyLength());
    std::memcpy(psk, authenticator.preSharedKey().constData(), pskLength);
    return pskLength;
}

unsigned TlsCryptographWolfSSL::pskServerTlsCallback(const char *identity,
                                                     unsigned char *psk,
                                                     unsigned maxPskLen)
{
    Q_ASSERT(q);

    QSslPreSharedKeyAuthenticator authenticator;
    QTlsBackend::setupServerPskAuth(
            &authenticator, identity,
            q->sslConfiguration().preSharedKeyIdentityHint(), maxPskLen);
    emit q->preSharedKeyAuthenticationRequired(&authenticator);

    if (authenticator.preSharedKey().isEmpty())
        return 0;

    const int pskLength = qMin(authenticator.preSharedKey().size(),
                               authenticator.maximumPreSharedKeyLength());
    std::memcpy(psk, authenticator.preSharedKey().constData(), pskLength);
    return pskLength;
}

unsigned TlsCryptographWolfSSL::pskClientTls13Callback(const char *cipherName,
                                                       char *identity,
                                                       unsigned maxIdentityLen,
                                                       unsigned char *psk,
                                                       unsigned maxPskLen)
{
    Q_ASSERT(q);

    /* Called per TLS 1.3 suite and for the binder. 0 means no PSK.
     * Opt-in only, as in the OpenSSL backend. */
    if (!tls13ExternalPskRequested() || !sslContextPointer || !cipherName)
        return 0;
    const char *pskCipher = sslContextPointer->tls13PskCipher();
    if (!pskCipher || std::strcmp(cipherName, pskCipher) != 0)
        return 0;

    if (!tls13Psk.asked) {
        tls13Psk.asked = true;
        QSslPreSharedKeyAuthenticator authenticator;
        QTlsBackend::setupClientPskAuth(&authenticator, nullptr, 0,
                                        maxIdentityLen, maxPskLen);
        emit q->preSharedKeyAuthenticationRequired(&authenticator);
        if (!authenticator.preSharedKey().isEmpty()) {
            tls13Psk.identity = authenticator.identity().left(
                    authenticator.maximumIdentityLength());
            tls13Psk.key = authenticator.preSharedKey().left(
                    authenticator.maximumPreSharedKeyLength());
        }
    }

    if (tls13Psk.key.isEmpty())
        return 0;

    std::memcpy(identity, tls13Psk.identity.constData(),
                tls13Psk.identity.size());
    identity[tls13Psk.identity.size()] = 0;
    std::memcpy(psk, tls13Psk.key.constData(), tls13Psk.key.size());
    return unsigned(tls13Psk.key.size());
}

unsigned TlsCryptographWolfSSL::pskServerTls13Callback(const char *identity,
                                                       unsigned char *psk,
                                                       unsigned maxPskLen,
                                                       const char **cipherName)
{
    Q_ASSERT(q);

    /* called per identity and suite; ask once per identity */
    const char *pskCipher
            = sslContextPointer ? sslContextPointer->tls13PskCipher() : nullptr;
    if (!pskCipher || !identity)
        return 0;

    const QByteArray offered(identity);
    if (!tls13Psk.asked || tls13Psk.identity != offered) {
        tls13Psk.asked = true;
        tls13Psk.identity = offered;
        tls13Psk.key.clear();
        QSslPreSharedKeyAuthenticator authenticator;
        QTlsBackend::setupServerPskAuth(
                &authenticator, identity,
                q->sslConfiguration().preSharedKeyIdentityHint(), maxPskLen);
        emit q->preSharedKeyAuthenticationRequired(&authenticator);
        tls13Psk.key = authenticator.preSharedKey().left(
                authenticator.maximumPreSharedKeyLength());
    }

    if (tls13Psk.key.isEmpty())
        return 0;

    *cipherName = pskCipher;
    std::memcpy(psk, tls13Psk.key.constData(), tls13Psk.key.size());
    return unsigned(tls13Psk.key.size());
}

void TlsCryptographWolfSSL::transmit()
{
    Q_ASSERT(q);
    Q_ASSERT(d);

    if (inSetAndEmitError || fatalErrorDetected)
        return;
    if (!ssl || inNativeHandshake)
        return;

    if (handshakeState == HandshakeState::Verifying)
        return;

    bool progressed;
    do {
        progressed = false;

        if (handshakeState == HandshakeState::InProgress
            || handshakeState == HandshakeState::Renegotiating) {
            if (d->isPaused())
                return;
            if (!doHandshake())
                return;
            progressed = true;
        }

        if (!ssl || handshakeState != HandshakeState::Done)
            return;

        if (!d->tlsWriteBuffer().isEmpty() && !writeEncrypted())
            return;

        if (!ssl)
            return;

        bool gotData = false;
        if (!readDecrypted(&gotData))
            return;
        progressed = progressed || gotData;
    } while (progressed && ssl && handshakeState == HandshakeState::Done);
}

bool TlsCryptographWolfSSL::doHandshake()
{
    QTcpSocket *plainSocket = d->plainTcpSocket();
    const bool client = d->tlsMode() == QSslSocket::SslClientMode;

    int result;
    {
        const ScopedBool inHandshake(inNativeHandshake, true);
        result = client ? wolfSSL_connect(ssl) : wolfSSL_accept(ssl);
    }

    /* a PSK slot may have aborted */
    if (finishDeferredFree() || !ssl
        || q->state() != QAbstractSocket::ConnectedState) {
        return false;
    }

    if (result != WOLFSSL_SUCCESS) {
        const int error = wolfSSL_get_error(ssl, result);
        if (isWantReadOrWrite(error))
            return false;

        if (pendingSocketError) {
            const ScopedBool bg(inSetAndEmitError, true);
            fatalErrorDetected = true;
            setErrorAndEmit(d, plainSocket->error(),
                            plainSocket->errorString());
            return false;
        }
        if (ioClosed) {
            /* reported by QSslSocket from the plain socket */
            return false;
        }

        fatalErrorDetected = true;
        {
            const ScopedBool bg(inSetAndEmitError, true);
            setErrorAndEmit(
                    d, QAbstractSocket::SslHandshakeFailedError,
                    QSslSocket::tr("Error during SSL handshake: %1")
                            .arg(QTlsBackendWolfSSL::errorString(error)));
        }
        /* send the queued alert first */
        plainSocket->flush();
        q->abort();
        return false;
    }

    return verifyPeer();
}

void TlsCryptographWolfSSL::storePeerCertificates()
{
    /* needs --enable-sessioncerts */
    QList<QSslCertificate> chain;
    if (WOLFSSL_X509_CHAIN *peerChain = wolfSSL_get_peer_chain(ssl)) {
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

    QTlsBackend::storePeerCertificate(d, chain.value(0));
    QTlsBackend::storePeerCertificateChain(d, chain);
}

bool TlsCryptographWolfSSL::verifyPeer()
{
    handshakeState = HandshakeState::Verifying;

    const auto mode = d->tlsMode();
    storePeerCertificates();

    const auto configuration = q->sslConfiguration();
    const auto peerCertificateChain = configuration.peerCertificateChain();
    const QSslCertificate peerCertificate = configuration.peerCertificate();

    QList<QSslError> errors;
    const auto addError = [this, &errors](const QSslError &error) {
        errors << error;
        emit q->peerVerifyError(error);
        return q->state() == QAbstractSocket::ConnectedState;
    };

    QList<QSslError> chainErrors;
    for (const CertificateError &error : std::as_const(certificateErrors)) {
        const QSslCertificate cert = peerCertificateChain.value(error.depth);
        const QSslError sslError(
                X509CertificateWolfSSL::sslErrorFromWolfSSL(
                        error.code, error.depth, peerCertificateChain),
                cert);
        if (!chainErrors.contains(sslError))
            chainErrors << sslError;
    }
    X509CertificateWolfSSL::addValidityErrors(&chainErrors);
    for (const QSslError &error : std::as_const(chainErrors)) {
        if (!addError(error))
            return false;
    }

    for (const QSslCertificate &cert : peerCertificateChain) {
        if (QSslCertificatePrivate::isBlacklisted(cert)
            && !addError(QSslError(QSslError::CertificateBlacklisted, cert))) {
            return false;
        }
    }

    const bool doVerifyPeer
            = configuration.peerVerifyMode() == QSslSocket::VerifyPeer
            || (configuration.peerVerifyMode() == QSslSocket::AutoVerifyPeer
                && mode == QSslSocket::SslClientMode);

    if (!peerCertificate.isNull()) {
        if (mode == QSslSocket::SslClientMode) {
            const auto verificationPeerName = d->verificationName();
            const QString peerName = verificationPeerName.isEmpty()
                    ? q->peerName()
                    : verificationPeerName;
            if (!isMatchingHostname(peerCertificate, peerName)
                && !addError(QSslError(QSslError::HostNameMismatch,
                                       peerCertificate))) {
                return false;
            }
        }
    } else if (doVerifyPeer) {
        /* PSK or resumption: no certificate */
        if (!wolfSSL_session_reused(ssl)
            && !addError(QSslError(QSslError::NoPeerCertificate))) {
            return false;
        }
    }

    if (!errors.isEmpty()) {
        sslErrors = errors;
        if (!checkSslErrors())
            return false;
        if (q->state() != QAbstractSocket::ConnectedState)
            return false;
    } else {
        sslErrors.clear();
    }

    continueHandshake();
    return ssl && handshakeState == HandshakeState::Done;
}

bool TlsCryptographWolfSSL::checkSslErrors()
{
    if (sslErrors.isEmpty())
        return true;

    emit q->sslErrors(sslErrors);
    if (d->verifyErrorsHaveBeenIgnored())
        return true;

    const QSslSocket::PeerVerifyMode verifyMode = q->peerVerifyMode();
    if (verifyMode == QSslSocket::VerifyNone
            || verifyMode == QSslSocket::QueryPeer) {
        return true;
    }
    if (verifyMode == QSslSocket::AutoVerifyPeer
            && d->tlsMode() != QSslSocket::SslClientMode) {
        return true;
    }

    if (q->pauseMode() & QAbstractSocket::PauseOnSslErrors) {
        QSslSocketPrivate::pauseSocketNotifiers(q);
        d->setPaused(true);
        return false;
    }

    fatalErrorDetected = true;
    setErrorAndEmit(d, QAbstractSocket::SslHandshakeFailedError,
                    sslErrors.constFirst().errorString());
    /* abort, so our Finished is never sent */
    d->plainTcpSocket()->abort();
    return false;
}

void TlsCryptographWolfSSL::continueHandshake()
{
    Q_ASSERT(q);
    Q_ASSERT(d);

    if (!ssl)
        return;

    switch (handshakeState) {
    case HandshakeState::Initial:
        return;
    case HandshakeState::InProgress:
    case HandshakeState::Renegotiating:
        transmit();
        return;
    case HandshakeState::Verifying:
        finishHandshake();
        return;
    case HandshakeState::Done:
        return;
    }
}

void TlsCryptographWolfSSL::finishHandshake()
{
    auto *plainSocket = d->plainTcpSocket();
    Q_ASSERT(plainSocket);

    if (const auto maxSize = d->maxReadBufferSize())
        plainSocket->setReadBufferSize(maxSize);

    if (wolfSSL_session_reused(ssl))
        QTlsBackend::setPeerSessionShared(d, true);

    const auto configuration = q->sslConfiguration();
    const auto mode = d->tlsMode();

    /* TLS 1.3 sessions come with the ticket (handleNewSession()) */
    if (mode == QSslSocket::SslClientMode && sslContextPointer
        && !configuration.testSslOption(QSsl::SslOptionDisableSessionSharing)) {
        if (sslContextPointer->cacheSession(ssl)
            && !configuration.testSslOption(
                    QSsl::SslOptionDisableSessionPersistence)) {
            if (!sslContextPointer->sessionASN1().isEmpty())
                QTlsBackend::setSessionAsn1(d,
                                            sslContextPointer->sessionASN1());
            QTlsBackend::setSessionLifetimeHint(
                    d, sslContextPointer->sessionTicketLifeTimeHint());
        }
    }

#ifdef HAVE_ALPN
    if (!configuration.allowedNextProtocols().isEmpty()) {
        char *protocol = nullptr;
        word16 protocolSize = 0;
        if (wolfSSL_ALPN_GetProtocol(ssl, &protocol, &protocolSize)
                    == WOLFSSL_SUCCESS
            && protocol && protocolSize) {
            QTlsBackend::setAlpnStatus(
                    d, QSslConfiguration::NextProtocolNegotiationNegotiated);
            QTlsBackend::setNegotiatedProtocol(
                    d, QByteArray(protocol, protocolSize));
        } else {
            /* wolfSSL: no ALPN and no match look the same */
            QTlsBackend::setAlpnStatus(
                    d, QSslConfiguration::NextProtocolNegotiationNone);
            QTlsBackend::setNegotiatedProtocol(d, {});
        }
    }
#endif /* HAVE_ALPN */

    handshakeState = HandshakeState::Done;
    d->setEncrypted(true);
    emit q->encrypted();
    if (d->isAutoStartingHandshake() && d->isPendingClose()) {
        d->setPendingClose(false);
        q->disconnectFromHost();
    }
}

bool TlsCryptographWolfSSL::writeEncrypted()
{
    auto &writeBuffer = d->tlsWriteBuffer();
    qint64 totalBytesWritten = 0;
    int nextDataBlockSize;
    while ((nextDataBlockSize = writeBuffer.nextDataBlockSize()) > 0) {
        const int written = wolfSSL_write(ssl, writeBuffer.readPointer(),
                                          nextDataBlockSize);
        if (written <= 0) {
            const int error = wolfSSL_get_error(ssl, written);
            if (isWantReadOrWrite(error)) {
                break;
            }
            handleWolfSSLError(error, QAbstractSocket::SslInternalError,
                               QSslSocket::tr("Unable to write data: %1"));
            return false;
        }
        writeBuffer.free(written);
        totalBytesWritten += written;
    }

    if (checkRefusedRenegotiation())
        return false;

    if (totalBytesWritten > 0) {
        bool &emittedBytesWritten = d->tlsEmittedBytesWritten();
        if (!emittedBytesWritten) {
            emittedBytesWritten = true;
            emit q->bytesWritten(totalBytesWritten);
            emittedBytesWritten = false;
        }
        emit q->channelBytesWritten(0, totalBytesWritten);
    }
    return ssl != nullptr;
}

bool TlsCryptographWolfSSL::readDecrypted(bool *gotData)
{
    /* Read until WANT_READ: wolfSSL_pending() does not count records
     * already in wolfSSL's input buffer. */
    if (closeNotifyReceived)
        return false;

    auto &buffer = d->tlsBuffer();
    while (ssl) {
        if (q->readChannelCount() == 0)
            break;

        bufferedBeforeRead = buffer.size();
        const int readBytes = wolfSSL_read(ssl, buffer.reserve(readChunkSize),
                                           readChunkSize);
        bufferedBeforeRead = -1;
        if (readBytes > 0) {
            buffer.chop(readChunkSize - readBytes);
            *gotData = true;
            if (bool *readyReadEmittedPointer = d->readyReadPointer())
                *readyReadEmittedPointer = true;
            emit q->readyRead();
            emit q->channelReadyRead(0);
            if (pendingNewSessionTicket && ssl) {
                pendingNewSessionTicket = false;
                emit q->newSessionTicketReceived();
            }
            continue;
        }
        buffer.chop(readChunkSize);

        const int error = wolfSSL_get_error(ssl, readBytes);

        if (pendingNewSessionTicket) {
            pendingNewSessionTicket = false;
            emit q->newSessionTicketReceived();
            if (!ssl)
                return false;
        }

        if (isWantReadOrWrite(error))
            break;

        if (error == WOLFSSL_ERROR_ZERO_RETURN) {
            shutdown = true;
            closeNotifyReceived = true;
            const ScopedBool bg(inSetAndEmitError, true);
            setErrorAndEmit(
                    d, QAbstractSocket::RemoteHostClosedError,
                    QSslSocket::tr("The TLS/SSL connection has been closed"));
            return false;
        }

        if (ioClosed && !pendingSocketError) {
            /* closed without close_notify */
            shutdown = true;
            return false;
        }

        handleWolfSSLError(error, QAbstractSocket::SslInternalError,
                           QSslSocket::tr("Error while reading: %1"));
        return false;
    }

    return !checkRefusedRenegotiation() && ssl;
}

void TlsCryptographWolfSSL::handleWolfSSLError(
        int error, QAbstractSocket::SocketError socketError,
        const QString &context)
{
    fatalErrorDetected = true;
    const ScopedBool bg(inSetAndEmitError, true);
    if (pendingSocketError) {
        auto *plainSocket = d->plainTcpSocket();
        setErrorAndEmit(d, plainSocket->error(), plainSocket->errorString());
        return;
    }
    setErrorAndEmit(d, socketError,
                    context.arg(QTlsBackendWolfSSL::errorString(error)));
}

bool TlsCryptographWolfSSL::checkRefusedRenegotiation()
{
    /* wolfSSL only warns with no_renegotiation; drop the connection */
    if (!ssl)
        return false;
    WOLFSSL_ALERT_HISTORY history = {};
    if (wolfSSL_get_alert_history(ssl, &history) != WOLFSSL_SUCCESS
        || history.last_tx.code != no_renegotiation) {
        return false;
    }

    fatalErrorDetected = true;
    shutdown = true;
    {
        const ScopedBool bg(inSetAndEmitError, true);
        setErrorAndEmit(
                d, QAbstractSocket::SslHandshakeFailedError,
                QSslSocket::tr("The peer requested a TLS renegotiation, "
                               "which is not supported"));
    }
    d->plainTcpSocket()->flush();
    q->abort();
    return true;
}

bool TlsCryptographWolfSSL::hasUndecryptedData() const
{
    return ssl && wolfSSL_pending(ssl) > 0;
}

void TlsCryptographWolfSSL::disconnectFromHost()
{
    Q_ASSERT(d);
    auto *plainSocket = d->plainTcpSocket();
    Q_ASSERT(plainSocket);

    if (ssl && !shutdown && !fatalErrorDetected
        && handshakeState == HandshakeState::Done
        && plainSocket->state() != QAbstractSocket::UnconnectedState) {
        shutdown = true;
        /* does not wait for the peer's close_notify */
        wolfSSL_shutdown(ssl);
    }
    plainSocket->disconnectFromHost();
}

void TlsCryptographWolfSSL::disconnected()
{
    Q_ASSERT(d);
    auto *plainSocket = d->plainTcpSocket();
    Q_ASSERT(plainSocket);

    shutdown = true;
    if (ssl && !inNativeHandshake
        && (plainSocket->bytesAvailable() > 0 || hasUndecryptedData())) {
        /* last chance to read, ignore readBufferSize */
        const ScopedBool draining(drainingOnDisconnect, true);
        const qint64 tmpReadBufferMaxSize = d->maxReadBufferSize();
        d->setMaxReadBufferSize(0);
        transmit();
        d->setMaxReadBufferSize(tmpReadBufferMaxSize);
    } else {
        destroySsl();
    }
    d->setEncrypted(false);
}

QSslCipher TlsCryptographWolfSSL::sessionCipher() const
{
    if (!ssl || handshakeState != HandshakeState::Done)
        return {};
    const char *name = wolfSSL_get_cipher_name(ssl);
    if (!name)
        return {};
    return QTlsBackendWolfSSL::ciphersuiteFromName(QLatin1StringView(name));
}

QSsl::SslProtocol TlsCryptographWolfSSL::sessionProtocol() const
{
    if (!ssl)
        return QSsl::UnknownProtocol;

    switch (wolfSSL_GetVersion(ssl)) {
    case WOLFSSL_TLSV1_2:
        return QSsl::TlsV1_2;
    case WOLFSSL_TLSV1_3:
        return QSsl::TlsV1_3;
    default:
        return QSsl::UnknownProtocol;
    }
}

} /* namespace QTlsPrivate */

QT_END_NAMESPACE
