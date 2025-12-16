# MIT License © 2025 Motohiro Suzuki
"""
Stage137: QSP Async Server (header-compatible)

- transport.message_frame の encode_frame / read_frame を利用
- KeyManager.sig を使って HMAC 署名を検証
- HANDSHAKE / TEXT / REKEY / CLOSE を処理
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Optional

from qsp_core.key_manager import KeyManager
from qsp_core.sig_adapter import sign, verify

from transport.message_frame import (
    QSPFrameType,
    encode_frame,
    read_frame,
)

LOG = logging.getLogger("ST137.SERVER")


def _default_initial_key() -> bytes:
    # クライアントと揃う必要がある（両者同じ関数にして事故を防止）
    import hashlib
    return hashlib.sha256(b"stage137-default-initial-key").digest()


class QSPServerAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9033, initial_key: Optional[bytes] = None) -> None:
        self.host = host
        self.port = port
        self.initial_key = initial_key or _default_initial_key()
        self._server: Optional[asyncio.base_events.Server] = None

        # ここがポイント：KeyManager に sig が必ず存在する
        self.km = KeyManager.create(self.initial_key)

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        addr = self._server.sockets[0].getsockname() if self._server and self._server.sockets else (self.host, self.port)
        LOG.info("Listening on %r", addr)
        async with self._server:
            await self._server.serve_forever()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        LOG.info("Session opened: %r", peer)

        try:
            while True:
                hdr, payload, sig_bytes = await read_frame(reader)

                # 署名検証
                msg = self.km.sign_message_bytes(
                    frame_type=int(hdr.frame_type),
                    flags=int(getattr(hdr, "flags", 0)),
                    seq=int(hdr.seq),
                    epoch=int(hdr.epoch),
                    payload=payload,
                )
                ok = verify(self.km.sig, msg, sig_bytes)
                LOG.info("%s verify=%s sid=%s seq=%d epoch=%d bytes=%d",
                         hdr.frame_type, ok, getattr(hdr, "session_id", b"")[:6], hdr.seq, hdr.epoch, len(payload))

                if not ok:
                    await self._send(writer, QSPFrameType.CLOSE, b"BAD_SIG", flags=0)
                    break

                if hdr.frame_type == QSPFrameType.HANDSHAKE:
                    # ここで session_id を “相手の値” に合わせる（以降の署名対象が一致する）
                    # transport 実装に session_id がある前提（あなたの screenshot からある）
                    self.km.session_id = hdr.session_id

                    # 応答
                    reply = json.dumps({"ok": True, "epoch": self.km.epoch}).encode()
                    await self._send(writer, QSPFrameType.HANDSHAKE, reply)
                    continue

                if hdr.frame_type == QSPFrameType.TEXT:
                    # ACK を返す
                    try:
                        txt = payload.decode("utf-8", errors="replace")
                    except Exception:
                        txt = "<binary>"
                    ack = ("ACK:" + txt).encode("utf-8", errors="replace")
                    await self._send(writer, QSPFrameType.TEXT, ack)
                    continue

                if hdr.frame_type == QSPFrameType.REKEY:
                    new_epoch = self.km.bump_epoch()
                    reply = json.dumps({"rekey": True, "epoch": new_epoch}).encode()
                    await self._send(writer, QSPFrameType.REKEY, reply)
                    continue

                if hdr.frame_type == QSPFrameType.CLOSE:
                    break

                # 未知フレームは CLOSE
                await self._send(writer, QSPFrameType.CLOSE, b"UNKNOWN_FRAME", flags=0)
                break

        except asyncio.IncompleteReadError:
            # 相手が切った
            pass
        except Exception:
            LOG.exception("Server handler crashed")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            LOG.info("Session closed: %r", peer)

    async def _send(self, writer: asyncio.StreamWriter, frame_type: QSPFrameType, payload: bytes, flags: int = 0) -> None:
        seq = self.km.next_seq()
        epoch = self.km.epoch

        msg = self.km.sign_message_bytes(int(frame_type), flags, seq, epoch, payload)
        sig_bytes = sign(self.km.sig, msg)

        blob = encode_frame(
            frame_type=frame_type,
            flags=flags,
            session_id=self.km.session_id,
            seq=seq,
            epoch=epoch,
            payload=payload,
            signature=sig_bytes,
        )
        writer.write(blob)
        await writer.drain()
