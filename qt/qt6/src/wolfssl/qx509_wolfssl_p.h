/* qx509_wolfssl_p.h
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

#ifndef QX509_WOLFSSL_P_H
#define QX509_WOLFSSL_P_H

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

#include "../shared/qx509_generic_p.h"

#include <QtNetwork/qsslcertificate.h>
#include <QtNetwork/qsslerror.h>

#include <QtCore/qbytearray.h>
#include <QtCore/qlist.h>
#include <QtCore/qstring.h>

QT_BEGIN_NAMESPACE

class QIODevice;
class QSslKey;

namespace QTlsPrivate {

/* Generic parsing; wolfSSL adds chain verification and PKCS#12. */
class X509CertificateWolfSSL final : public X509CertificateGeneric
{
public:
    TlsKey *publicKey() const override;

    static QList<QSslError> verify(const QList<QSslCertificate> &chain,
                                   const QString &hostName);
    static QList<QSslError> verify(const QList<QSslCertificate> &caCertificates,
                                   const QList<QSslCertificate> &chain,
                                   const QString &hostName);

    static bool importPkcs12(QIODevice *device, QSslKey *key,
                             QSslCertificate *cert,
                             QList<QSslCertificate> *caCertificates,
                             const QByteArray &passPhrase);

    static QSslError::SslError sslErrorFromWolfSSL(
            int code, int depth, const QList<QSslCertificate> &chain);
    /* wolfSSL gives one error per cert; add the date errors it hides */
    static void addValidityErrors(QList<QSslError> *errors);
};

} /* namespace QTlsPrivate */

QT_END_NAMESPACE

#endif /* QX509_WOLFSSL_P_H */
