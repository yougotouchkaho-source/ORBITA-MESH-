# ORBITA Mesh Core — 0.1.4

A small, runnable proof-of-function for a serverless-by-design peer-to-peer core.
It is **not** a finished cross-platform product and has not undergone a security audit.

## What works in this version

- Persistent local Ed25519 identities.
- Direct TCP peer connections; no ORBITA-owned server, account, relay, or cloud.
- Signed ephemeral X25519 handshake and HKDF-SHA256 session key derivation.
- ChaCha20-Poly1305 encrypted, sequence-numbered messages.
- Local SQLite message persistence, WAL mode, and bounded busy timeout.
- Manual trust bootstrapping by exchanging fingerprints out of band.
- Encrypted delivery acknowledgement.
- Concurrent listener (up to 32 workers).
- Idempotent message IDs; conflicting reuse is rejected.
- Local message history with limit and peer filtering.
- Signed IPv4 multicast LAN discovery.
- Verified discovered peers are persisted locally; `orbita peers` lists them and `orbita send-to <FINGERPRINT> --text ...` sends using the last discovered address.

## Requirements

Python 3.10+ and `cryptography`.

```bash
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e .
```

## Quick start

On both devices:

```bash
orbita init
orbita fingerprint
```

Exchange fingerprints over a separate trusted channel, then on each device:

```bash
orbita trust <OTHER_NODE_FINGERPRINT>
```

On device A:

```bash
orbita listen --host 0.0.0.0 --port 47831
```

On device B:

```bash
orbita send --host <A_IP> --port 47831 --text "Hello from ORBITA"
```

Messages are stored locally in `~/.orbita/mesh.sqlite3`.

History:

```bash
orbita history --limit 50
orbita history --peer <FULL_PEER_FINGERPRINT>
```

LAN discovery:

```bash
orbita discover --timeout 8
orbita peers
orbita send-to <FULL_PEER_FINGERPRINT> --text "Hello"
```

A running listener periodically emits signed IPv4 multicast beacons. Discovery only works on a compatible local network.

## Current limitations

- No internet-wide discovery, NAT traversal, rendezvous, relay, or guaranteed direct reachability.
- No full application UI, file synchronization, CRDT database, application runtime, or mobile/desktop builds.
- Trust is manually bootstrapped; there is no global identity directory or certificate authority.
- This is an experimental CLI message core, not a production daemon. It has not undergone a formal security audit. Do not use it for sensitive production traffic.

## Tests

```bash
python -m unittest discover -s tests -v
```
