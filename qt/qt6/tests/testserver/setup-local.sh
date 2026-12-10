#!/usr/bin/env bash
# Copyright (C) 2026 wolfSSL Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Sets up Qt's network test server (qtbase/tests/testserver) directly on an
# Ubuntu 24.04/26.04 or Debian 13 host, without docker: apache2, squid,
# dante, xinetd echo and cyrus imaps, all reachable as *.test-net.qt.local
# (127.0.0.1).
# Run as root. Usage: setup-local.sh <qtbase source dir>
set -ex
QTBASE=$(realpath "${1:?usage: $0 <qtbase>}")
TS=$QTBASE/tests/testserver
export USER=qt-test-server PASS=password

HERE=$(dirname "$(realpath "$0")")

# Debian 13 has no dante-server; fallback-servers.py stands in for any of
# dante-server and xinetd that the distribution does not ship.
has() { apt-cache show "$1" > /dev/null 2>&1; }
PKGS="apache2 squid cyrus-imapd sasl2-bin rsyslog"
for p in dante-server xinetd; do has $p && PKGS="$PKGS $p"; done
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    $PKGS python3
fallback() {
    pkill -f "fallback-servers.py $1" || true
    nohup python3 "$HERE/fallback-servers.py" $1 \
        > /var/log/qt-test-fallback-$1.log 2>&1 &
}

# Names used when the tests are built with QT_TEST_SERVER_NAME (see
# docker-compose here); the certificate is *.test-net.qt.local.
D=test-net.qt.local
grep -q "apache2.$D" /etc/hosts || echo "127.0.0.1 qt-test-server.$D \
apache2.$D squid.$D danted.$D cyrus.$D echo.$D vsftpd.$D ftp-proxy.$D \
iptables.$D qt-test-server.wildcard.dev.$D" >> /etc/hosts

# common/startup.sh
id $USER || { useradd -m -s /bin/bash $USER; echo "$USER:$PASS" | chpasswd; }
cp $TS/common/testdata/system/passwords /home/$USER/
# common/ssl.sh
mkdir -p -m 700 /home/$USER/ssl-certs/private
cp $TS/common/testdata/ssl/qt-test-server-cert.pem /home/$USER/ssl-certs/
cp $TS/common/testdata/ssl/private/qt-test-server-key.pem \
    /home/$USER/ssl-certs/private/
chown -R $USER: /home/$USER

# apache2/apache2.sh
T=$TS/apache2/testdata
id httptest || { useradd httptest; echo "httptest:httptest" | chpasswd; }
a2enmod ssl dav_fs headers deflate auth_digest cgi
cp $T/{main,security,ssl,dav}.conf /etc/apache2/conf-available/
a2enconf main security ssl dav
# The test server key is RSA 1024; OpenSSL 3 refuses it at level 1.
echo "SSLCipherSuite DEFAULT:@SECLEVEL=0" >> /etc/apache2/conf-available/ssl.conf
cp $T/deflate.conf /etc/apache2/mods-available/
mkdir -p -m 1777 /home/writeables/dav
a2dissite '*' || true
rm -rf /home/$USER/www; cp -r $T/www /home/$USER/www
W=/home/$USER/www/htdocs
cp $T/www/htdocs/protected/rfc3252.txt $W/
mkdir -p $W/deflate
ln -sf $W/rfc3252.txt $W/deflate/
ln -sf $W/rfc3252.txt $W/rfcs-auth/
seq 20 | xargs -i cat $W/rfc3252.txt > $W/bigfile
ln -sf $W/protected/cgi-bin/md5sum.cgi /home/$USER/www/cgi-bin/
touch -d "2007-05-22 12:04:57 GMT" $W/fluke.gif
dd if=/dev/zero of=$W/mediumfile bs=1 count=0 seek=10000000
ln -sf $W/rfcs/rfc2616.html $W/deflate/
chown -R $USER: /home/$USER
service apache2 restart

# squid/squid.sh
cp $TS/squid/testdata/squid{,-authenticating-ntlm}.conf /etc/squid/
# Squid 7 (Ubuntu 26.04) rejects hierarchy_stoplist and no longer ships
# ntlm_smb_lm_auth. Use ntlm_fake_auth (accepts any user) or, without it,
# run 3130 without NTLM so that the port is still there.
N=/etc/squid/squid-authenticating-ntlm.conf
sed -i '/^hierarchy_stoplist/d' $N
if [ ! -x /usr/lib/squid/ntlm_smb_lm_auth ]; then
    if [ -x /usr/lib/squid/ntlm_fake_auth ]; then
        sed -i "s,^auth_param ntlm program .*,auth_param ntlm program \
/usr/lib/squid/ntlm_fake_auth," $N
    else
        sed -i -e '/^auth_param ntlm/d' -e '/proxy_auth REQUIRED/d' \
            -e 's/port3130 ntlm_users/port3130/' $N
    fi
fi
if [ -f /etc/init.d/squid ]; then
sed -e 's,NAME=squid,NAME=squid-authenticating-ntlm,' \
    -e 's,CONFIG=/etc/squid/squid.conf,CONFIG=/etc/squid/squid-authenticating-ntlm.conf,' \
    -e 's,SQUID_ARGS="-YC -f $CONFIG",SQUID_ARGS="-D -YC -f $CONFIG",' \
    /etc/init.d/squid > /etc/init.d/squid-authenticating-ntlm
chmod +x /etc/init.d/squid-authenticating-ntlm
service squid restart || true
service squid-authenticating-ntlm restart || true
# systemd without SysV support (Ubuntu 26.04) cannot start the copied
# script; start the instance directly if 3130 is not there.
sleep 1
(exec 3<> /dev/tcp/127.0.0.1/3130) 2> /dev/null || squid -YC -f $N || true
else
    # No SysV script (systemd-only packaging): start both instances directly.
    for c in squid squid-authenticating-ntlm; do
        squid -k shutdown -f /etc/squid/$c.conf 2> /dev/null && sleep 2
        squid -YC -f /etc/squid/$c.conf || true
    done
fi

# danted/danted.sh (bound to lo instead of eth0)
if ! has dante-server; then
    fallback socks
else
id qsockstest || { useradd -d /dev/null -s /bin/false qsockstest;
                   echo "qsockstest:$PASS" | chpasswd; }
cp $TS/danted/testdata/danted{,-authenticating}.conf /etc/
sed -i 's,eth0,lo,' /etc/danted.conf /etc/danted-authenticating.conf
if [ -f /etc/init.d/danted ]; then
    sed -e 's,danted.conf,danted-authenticating.conf,g' \
        -e 's,/run/danted.pid,/run/danted-authenticating.pid,g' \
        -e 's,NAME=danted,NAME=danted-authenticating,' \
        /etc/init.d/danted > /etc/init.d/danted-authenticating
    chmod +x /etc/init.d/danted-authenticating
fi
service danted restart || true
service danted-authenticating restart || true
# Ubuntu 26.04: the service command can succeed without starting the
# second instance, so check the ports and start danted directly.
listening() { (exec 3<> /dev/tcp/127.0.0.1/$1) 2> /dev/null; }
sleep 1
listening 1080 || danted -D -f /etc/danted.conf -p /run/danted.pid || true
listening 1081 ||
    danted -D -f /etc/danted-authenticating.conf -p /run/danted-auth.pid ||
    true
fi

# echo/echo.sh
if ! has xinetd; then
    fallback xinetd
else
sed -i 's/disable\t\t= yes/disable = no/' /etc/xinetd.d/echo
sed -i 's/disable\t\t= yes/disable = no/' /etc/xinetd.d/daytime
service xinetd restart
fi

# cyrus/cyrus.sh
grep -q tls_cert_file /etc/imapd.conf || {
  echo "tls_cert_file: /home/$USER/ssl-certs/qt-test-server-cert.pem"
  echo "tls_key_file: /home/$USER/ssl-certs/private/qt-test-server-key.pem"
} >> /etc/imapd.conf
chmod +x /home/$USER /home/$USER/ssl-certs /home/$USER/ssl-certs/private
chmod o+r /home/$USER/ssl-certs/private/qt-test-server-key.pem
mkdir -m 007 -p /run/cyrus/proc
sed -i 's/#imaps\t\tcmd="imapd/imaps\t\tcmd="imapd/' /etc/cyrus.conf
# Only imap/imaps: cyrmaster exits when another service's binary is missing.
sed -i -E 's/^(\s+)(pop3s?|nntps?|https?|lmtpunix|sieve)(\s+cmd=)/\1#\2\3/' \
    /etc/cyrus.conf
# The 1024-bit test server key needs OpenSSL security level 0.
cat > /etc/ssl/openssl-qt-test-server.cnf <<'CNF'
openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
CipherString = DEFAULT:@SECLEVEL=0
CNF
# Also in imapd.conf: systemd (Ubuntu 26.04) does not read the export line.
grep -q '^tls_ciphers' /etc/imapd.conf ||
    echo 'tls_ciphers: DEFAULT:@SECLEVEL=0' >> /etc/imapd.conf
grep -q OPENSSL_CONF /etc/default/cyrus-imapd ||
    echo 'export OPENSSL_CONF=/etc/ssl/openssl-qt-test-server.cnf' \
        >> /etc/default/cyrus-imapd
service cyrus-imapd restart
