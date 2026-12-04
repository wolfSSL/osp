/* qtlskey_wolfssl_p.h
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

#ifndef QTLSKEY_WOLFSSL_P_H
#define QTLSKEY_WOLFSSL_P_H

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

#include "../shared/qtlskey_generic_p.h"

#include <QtCore/qbytearray.h>

QT_BEGIN_NAMESPACE

namespace QTlsPrivate {

/* Keys are parsed by Qt's generic ASN.1 code. The backend supplies the
 * symmetric ciphers used for encrypted PEM keys, and decrypts encrypted
 * PKCS#8 keys with wolfCrypt, which also knows the PBES2/AES and PKCS#12
 * schemes that the generic code does not. */
class TlsKeyWolfSSL final : public TlsKeyGeneric
{
public:
    using TlsKeyGeneric::TlsKeyGeneric;

    void decodeDer(KeyType type, KeyAlgorithm algorithm, const QByteArray &der,
                   const QByteArray &passPhrase, bool deepClear) override;

    QByteArray decrypt(Cipher cipher, const QByteArray &data,
                       const QByteArray &key,
                       const QByteArray &iv) const override;
    QByteArray encrypt(Cipher cipher, const QByteArray &data,
                       const QByteArray &key,
                       const QByteArray &iv) const override;
};

} /* namespace QTlsPrivate */

QT_END_NAMESPACE

#endif /* QTLSKEY_WOLFSSL_P_H */
