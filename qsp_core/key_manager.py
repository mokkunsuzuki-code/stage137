# MIT License © 2025 Motohiro Suzuki
"""
Stage137: KeyManager (minimal, stable)

サーバー側エラー:
  AttributeError: 'KeyManager' object has no attribute 'sig'
を確実に潰すため、KeyManager に .sig を持たせる。

また、frame署名用の msg 組み立て規則もここに集約する。
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from typing import Optional


def _kdf(initial_key: bytes, label: bytes, out_len: int = 32) -> bytes:
    # シンプルな KDF（デモ用）。依存無しで安定。
    h = hashlib.sha256(initial_key + b"|" + label).digest()
    if out_len <= len(h):
        return h[:out_len]
    # out_len > 32 の場合は伸ばす（今回は不要想定）
    out = bytearray()
    ctr = 0
    while len(out) < out_len:
        out.extend(hashlib.sha256(h + bytes([ctr])).digest())
        ctr = (ctr + 1) % 256
    return bytes(out[:out_len])


@dataclass
class KeyManager:
    """
    - sig: 署名（HMAC）キー
    - session_id: transport のヘッダに載る
    - epoch/seq: フレームの整合に使う
    """
    initial_key: bytes
    session_id: bytes
    epoch: int = 1
    _seq: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.initial_key, (bytes, bytearray)):
            raise TypeError("initial_key must be bytes")
        if not isinstance(self.session_id, (bytes, bytearray)):
            raise TypeError("session_id must be bytes")
        # これが無いと server が落ちていた
        self.sig: bytes = _kdf(self.initial_key, b"sig", 32)

    @classmethod
    def create(cls, initial_key: bytes, session_id: Optional[bytes] = None) -> "KeyManager":
        if session_id is None:
            # session_id の長さは transport 実装に依存するが、
            # 8～16 bytes のどちらでも扱いやすいよう 16 を採用
            session_id = os.urandom(16)
        return cls(initial_key=initial_key, session_id=session_id, epoch=1, _seq=1)

    def next_seq(self) -> int:
        s = self._seq
        self._seq += 1
        return s

    def bump_epoch(self) -> int:
        self.epoch += 1
        return self.epoch

    def sign_message_bytes(self, frame_type: int, flags: int, seq: int, epoch: int, payload: bytes) -> bytes:
        """
        “署名対象バイト列” のルール：
          frame_type(4) | flags(4) | seq(4) | epoch(4) | session_id_len(4) | session_id | payload_len(4) | payload
        ※ transport ヘッダの実装差分に左右されないように自前で固定
        """
        if payload is None:
            payload = b""
        sid = self.session_id
        return b"".join(
            [
                struct.pack(">IIII", int(frame_type), int(flags), int(seq), int(epoch)),
                struct.pack(">I", len(sid)),
                sid,
                struct.pack(">I", len(payload)),
                payload,
            ]
        )
