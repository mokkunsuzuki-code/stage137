Stage137 Specification
MIT License © 2025 Motohiro Suzuki

## Title
Stage137: QSP Async Client/Server – Handshake & Signature Verification Boundary

## Purpose
Stage137 verifies that the QSP protocol correctly:
- Establishes an async TCP session
- Exchanges HANDSHAKE frames
- Performs signature verification on the server side
- Immediately terminates sessions on verification failure

This stage intentionally validates **secure failure behavior**.

## Scope
- Async TCP communication (asyncio)
- Custom frame format (QSPFrameHeader)
- Session ID, sequence, epoch handling
- Signature verification on HANDSHAKE
- Immediate session termination on invalid signature

## Out of Scope
- Successful authenticated data transfer
- Rekeying (planned for later stages)
- PQC production deployment

## Expected Behavior
1. Client connects to server
2. Client sends HANDSHAKE frame
3. Server verifies signature
4. If verification fails:
   - Server closes session immediately
   - Client receives IncompleteReadError
5. This behavior is considered **correct and secure**

## Security Rationale
Fail-fast session termination prevents:
- Downgrade attacks
- Forged handshake continuation
- Unauthorized session establishment

## Completion Criteria
- HANDSHAKE exchange observed
- Server-side verification executed
- Session closed on verification failure
- Client-side error confirms server-initiated termination

Stage137 is complete when secure failure is confirmed.