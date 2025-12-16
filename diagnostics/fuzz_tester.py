# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import os
import struct
import random


async def send_random_garbage(host: str, port: int, rounds: int = 60) -> None:
    modes = ["random_bytes", "short_header", "bad_magic", "bad_len"]

    for r in range(1, rounds + 1):
        mode = random.choice(modes)
        reader, writer = await asyncio.open_connection(host, port)

        try:
            if mode == "random_bytes":
                writer.write(os.urandom(random.randint(1, 128)))

            elif mode == "short_header":
                writer.write(os.urandom(random.randint(1, 11)))  # header is 12 bytes

            elif mode == "bad_magic":
                # magic wrong but header size ok
                hdr = struct.pack("!I B B H I", 0xDEADBEEF, 1, 1, 0, 0)
                writer.write(hdr)

            elif mode == "bad_len":
                # claims huge payload
                hdr = struct.pack("!I B B H I", 0x51535031, 1, 1, 0, 0x7FFFFFFF)
                writer.write(hdr)

            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

        print(f"[ST137][FUZZ][INFO] ROUND {r} mode={mode}")
