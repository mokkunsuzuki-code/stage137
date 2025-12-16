# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os


def initial_session_key() -> bytes:
    # Demo: random 32 bytes. (In later stages, replace with QKD key feed.)
    return os.urandom(32)
