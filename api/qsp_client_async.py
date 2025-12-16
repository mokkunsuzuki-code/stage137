# MIT License © 2025 Motohiro Suzuki
"""
Stage137: QSP Async Client (transport/message_frame based)

目的:
- transport.message_frame の encode_frame / read_frame を使って
  HANDSHAKE / TEXT / REKEY / CLOSE の最小動作を行う。
- KeyManager などの別モジュール仕様差分に依存しない（今回の落ちている原因を根絶）

前提:
- transport/message_frame.py 側に以下が存在する:
    - QSPFrameType (Enum)
    - encode_frame(frame_type, session_id, seq, epoch, payload, signature=b"", flags=0) -> bytes
    - read_frame(reader) -> Tuple[QSPFrameHeader, bytes, bytes]
"""

from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass
from typing import Optional, Tuple

from transport.message_frame import (
    QSPFrameType,
    encode_frame,
    read_frame,
)

log = logging.getLogger(__name__)


@dataclass
class _State:
    session_id: bytes
    seq: int = 0
    epoch: int = 1


class QSPClientAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9033) -> None:
        self.host = host
        self.port = port
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None

        # session_id は 16 bytes を想定（UUID互換の長さに合わせる）
        self.st = _State(session_id=os.urandom(16), seq=0, epoch=1)

    # -------------------------
    # low-level helpers
    # -------------------------
    def _next_seq(self) -> int:
        self.st.seq += 1
        return self.st.seq

    async def _send_frame(self, frame_type: QSPFrameType, payload: bytes = b"", signature: bytes = b"", flags: int = 0) -> None:
        if not self.writer:
            raise RuntimeError("writer is not ready. call connect() first.")

        seq = self._next_seq()
        epoch = self.st.epoch

        blob = encode_frame(
            frame_type=frame_type,
            session_id=self.st.session_id,
            seq=seq,
            epoch=epoch,
            payload=payload,
            signature=signature,
            flags=flags,
        )
        self.writer.write(blob)
        await self.writer.drain()

    async def _recv_frame(self) -> Tuple[object, bytes, bytes]:
        if not self.reader:
            raise RuntimeError("reader is not ready. call connect() first.")
        return await read_frame(self.reader)

    # -------------------------
    # public API
    # -------------------------
    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        log.info("[CLIENT] Connected to %s:%s", self.host, self.port)

        # HANDSHAKE: 最小のpayload（必要なら後で仕様に合わせる）
        await self._send_frame(QSPFrameType.HANDSHAKE, payload=b"HELLO_STAGE137")

        # サーバーからの返答を1つ読む（HANDSHAKE ACK想定）
        hdr, payload, sig = await self._recv_frame()
        log.info("[CLIENT] HANDSHAKE reply: payload_len=%d sig_len=%d", len(payload), len(sig))

    async def send_text(self, text: str) -> None:
        data = text.encode("utf-8")
        await self._send_frame(QSPFrameType.TEXT, payload=data)

        # 返答を読む（ACK想定。返答が無い設計ならここを外す）
        hdr, payload, sig = await self._recv_frame()
        try:
            msg = payload.decode("utf-8", errors="replace")
        except Exception:
            msg = repr(payload)
        log.info("[CLIENT] reply: %s", msg)

    async def rekey(self) -> None:
        # REKEY: epoch を進める要求（payloadは最小）
        await self._send_frame(QSPFrameType.REKEY, payload=b"REKEY")

        # 返答を読む（ACK想定）
        hdr, payload, sig = await self._recv_frame()
        log.info("[CLIENT] REKEY reply: payload_len=%d sig_len=%d", len(payload), len(sig))

        # REKEY が受理された前提で epoch を進める
        self.st.epoch += 1

    async def close(self) -> None:
        try:
            if self.writer:
                await self._send_frame(QSPFrameType.CLOSE, payload=b"BYE")
        except Exception:
            pass

        try:
            if self.writer:
                self.writer.close()
                await self.writer.wait_closed()
        finally:
            self.reader = None
            self.writer = None
            log.info("[CLIENT] closed")
