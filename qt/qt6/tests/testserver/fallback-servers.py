#!/usr/bin/env python3
# Copyright (C) 2026 wolfSSL Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Stand-ins for services whose packages a distribution no longer ships
# (Debian 13 has no dante-server). setup-local.sh starts this only for the
# missing ones. Python standard library only.
#
#   fallback-servers.py socks    SOCKS5 on 1080 (none or username) and
#                                1081 (username only), like danted.conf and
#                                danted-authenticating.conf. CONNECT only.
#   fallback-servers.py xinetd   echo on 7 and daytime on 13 (TCP)
import asyncio
import socket
import struct
import sys
import time

USER, PASSWORD = b"qsockstest", b"password"


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except (ConnectionError, OSError):
        writer.close()


async def socks(reader, writer, auth_only):
    try:
        ver, n = await reader.readexactly(2)
        methods = await reader.readexactly(n)
        if ver != 5:
            return writer.close()
        if 2 in methods:
            writer.write(b"\x05\x02")
            await writer.drain()
            _, ulen = await reader.readexactly(2)
            user = await reader.readexactly(ulen)
            (plen,) = await reader.readexactly(1)
            password = await reader.readexactly(plen)
            ok = user == USER and password == PASSWORD
            writer.write(b"\x01\x00" if ok else b"\x01\x01")
            await writer.drain()
            if not ok:
                return writer.close()
        elif 0 in methods and not auth_only:
            writer.write(b"\x05\x00")
            await writer.drain()
        else:
            writer.write(b"\x05\xff")
            await writer.drain()
            return writer.close()

        _, cmd, _, atyp = await reader.readexactly(4)
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET,
                                    await reader.readexactly(4))
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6,
                                    await reader.readexactly(16))
        elif atyp == 3:
            (alen,) = await reader.readexactly(1)
            host = (await reader.readexactly(alen)).decode()
        else:
            return writer.close()
        (port,) = struct.unpack("!H", await reader.readexactly(2))

        def reply(code, addr=("0.0.0.0", 0)):
            family = socket.AF_INET6 if ":" in addr[0] else socket.AF_INET
            raw = socket.inet_pton(family, addr[0])
            return (bytes([5, code, 0, 4 if family == socket.AF_INET6
                           else 1]) + raw + struct.pack("!H", addr[1]))

        if cmd != 1:
            writer.write(reply(7))
            await writer.drain()
            return writer.close()
        try:
            r2, w2 = await asyncio.wait_for(
                asyncio.open_connection(host, port), 10)
        except socket.gaierror:
            writer.write(reply(4))
            await writer.drain()
            return writer.close()
        except (OSError, asyncio.TimeoutError):
            writer.write(reply(5))
            await writer.drain()
            return writer.close()
        writer.write(reply(0, w2.get_extra_info("sockname")[:2]))
        await writer.drain()
        await asyncio.gather(pipe(reader, w2), pipe(r2, writer))
        w2.close()
        writer.close()
    except (asyncio.IncompleteReadError, ConnectionError, OSError):
        writer.close()


async def echo(reader, writer):
    await pipe(reader, writer)
    writer.close()


async def daytime(reader, writer):
    writer.write(time.strftime("%d %b %Y %H:%M:%S %Z\r\n").encode())
    await writer.drain()
    writer.close()


async def main(mode):
    if mode == "socks":
        handlers = {1080: lambda r, w: socks(r, w, False),
                    1081: lambda r, w: socks(r, w, True)}
    elif mode == "xinetd":
        handlers = {7: echo, 13: daytime}
    else:
        sys.exit("usage: fallback-servers.py socks|xinetd")
    servers = [await asyncio.start_server(h, "127.0.0.1", port)
               for port, h in handlers.items()]
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else ""))
