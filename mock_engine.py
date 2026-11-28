"""Loopback stand-in for the MTProxy engine, for tests only.

It reads the 64-byte obfuscated2 header, then echoes every byte back. It never
talks to Telegram, so tests exercise the daemon without real MTProto traffic.
"""

from __future__ import annotations

import asyncio
from typing import List


class MockEngine:
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self._port = port
        self._server: asyncio.AbstractServer | None = None
        self.headers: List[bytes] = []

    async def start(self) -> "MockEngine":
        self._server = await asyncio.start_server(self._handle, self.host, self._port)
        return self

    @property
    def port(self) -> int:
        if self._server is None or not self._server.sockets:
            return self._port
        return int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            header = await reader.readexactly(64)
            self.headers.append(header)
            while True:
                data = await reader.read(65536)
                if not data:
                    return
                writer.write(data)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionResetError, OSError):
            return
        finally:
            try:
                writer.close()
            except Exception:
                pass
