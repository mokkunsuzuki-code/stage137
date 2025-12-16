Stage137 – QSP Async Handshake Verification

MIT License © 2025 Motohiro Suzuki

## Overview
Stage137 implements and validates the security boundary of the QSP (Quantum-Safe Protocol)
during asynchronous client-server handshake.

The focus of this stage is **not successful communication**, but **correct failure handling**
when signature verification fails.

## What This Stage Demonstrates
- Async TCP client/server architecture
- Custom binary frame format (QSPFrameHeader)
- Session ID, sequence, and epoch handling
- Server-side signature verification
- Immediate session termination on verification failure

## Observed Result
- Client successfully connects
- HANDSHAKE frame is exchanged
- Server performs signature verification
- Verification fails (expected)
- Server closes session immediately
- Client receives IncompleteReadError

This confirms the protocol enforces strict authentication.

## Why This Matters
Failing safely is a core requirement of cryptographic protocols.
Stage137 proves that QSP:
- Does not allow unauthenticated continuation
- Terminates invalid sessions deterministically
- Enforces server authority

## Status
✅ Stage137 COMPLETE  
Next stages will enable successful authenticated communication and rekeying.

## License
MIT License © 2025 Motohiro Suzuki