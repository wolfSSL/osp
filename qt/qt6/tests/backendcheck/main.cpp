/* main.cpp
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

/* Checks that Qt loads the wolfssl backend and can use it. */

#include <QtCore/qcoreapplication.h>
#include <QtCore/qdebug.h>
#include <QtNetwork/qsslcertificate.h>
#include <QtNetwork/qsslconfiguration.h>
#include <QtNetwork/qsslsocket.h>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);

    const QList<QString> backends = QSslSocket::availableBackends();
    qInfo() << "availableBackends:" << backends;
    qInfo() << "activeBackend:" << QSslSocket::activeBackend();
    if (!backends.contains(QStringLiteral("wolfssl"))) {
        qCritical("FAIL: wolfssl backend not loaded");
        return 1;
    }
    if (!QSslSocket::setActiveBackend(QStringLiteral("wolfssl")))
        qInfo() << "setActiveBackend(wolfssl) returned false (already active?)";

    qInfo() << "library version:" << QSslSocket::sslLibraryVersionString()
            << Qt::hex << QSslSocket::sslLibraryVersionNumber();
    qInfo() << "build version:" << QSslSocket::sslLibraryBuildVersionString();
    qInfo() << "supportedProtocols:"
            << QSslSocket::supportedProtocols(QStringLiteral("wolfssl"));
    qInfo() << "implementedClasses:"
            << QSslSocket::implementedClasses(QStringLiteral("wolfssl"));

    /* System CA certificates (Unix files, macOS keychains, Windows ROOT store).
     */
    const auto systemCas = QSslConfiguration::systemCaCertificates();
    qInfo() << "systemCaCertificates:" << systemCas.size();
    if (systemCas.isEmpty())
        qWarning("WARN: no system CA certificates found");
    else if (QSslConfiguration::defaultConfiguration().caCertificates().size()
             != systemCas.size())
        qWarning("WARN: default CA certificates differ from the system ones");

    /* Certificate parsing goes through the backend's (shared generic) X.509
     * code. */
    const QByteArray pem = argc > 1 ? QByteArray(argv[1]) : QByteArray();
    if (!pem.isEmpty()) {
        const auto certs
            = QSslCertificate::fromPath(QString::fromLocal8Bit(pem));
        qInfo() << "certificates parsed from" << pem << ":" << certs.size();
        if (!certs.isEmpty())
            qInfo() << "  subject CN:"
                    << certs.first().subjectInfo(QSslCertificate::CommonName);
        if (certs.isEmpty())
            return 1;
    }
    qInfo("PASS");
    return 0;
}
