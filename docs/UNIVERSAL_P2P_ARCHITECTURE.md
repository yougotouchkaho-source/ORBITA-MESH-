# ORBITA Universal P2P — Architecture 0.2

## Product boundary

ORBITA is a peer-to-peer connectivity layer and application protocol, not a
messenger and not a hosted backend. Applications integrate through an SDK,
a local bridge, or a platform-specific runtime. ORBITA does not require an
ORBITA-operated account service, cloud database, or central application server.

## Integration surfaces

1. **Embedded SDK** — preferred. The application explicitly publishes and
   consumes typed events through ORBITA APIs.
2. **Local Bridge** — loopback HTTP interface for legacy applications that can
   call a local endpoint. It is opt-in and token-protected.
3. **Runtime / OS adapters** — future native components for Windows, Linux,
   macOS, Android and iOS. OS sandboxing means they cannot transparently attach
   to every third-party application.
4. **Browser SDK** — future WebRTC/WebTransport adapter subject to browser
   permissions, secure-context rules and network policy.

An application downloaded from a website is not automatically network-enabled:
it must embed the SDK, call the local bridge, expose a documented extension
point, or be supported by a platform adapter. App-store sandbox rules apply.

## Network layers

- Identity: local Ed25519 key pair and SHA-256 fingerprint.
- Trust: explicit fingerprint exchange in this prototype; no central CA.
- Handshake: signed ephemeral X25519 public keys, fresh nonces, timestamp
  checks, responder binding to the initiator transcript and HKDF-SHA256 key
  derivation.
- Transport encryption: separate directional AES-256-GCM keys for each side;
  transcript hash is used as AEAD associated data.
- Message envelope: canonical JSON, app ID, topic, timestamp, message ID,
  sender public key and Ed25519 signature.
- Transport: length-prefixed TCP frames.
- Local discovery: signed IPv4 multicast announcements on 239.192.77.77:47777;
  peers are stored in a local SQLite peer book. Discovery is LAN-only and does
  not imply trust or internet-wide reachability.
- Delivery: receiver validates the authenticated peer, decrypts and verifies
  the message before dispatching a topic handler; acknowledgments are returned
  inside the encrypted session and bound to the message ID and receiver ID.
- Replay controls: handshake nonces and message IDs are checked in process
  memory; persistence across restarts is not implemented.
- Future transports: IPv6 candidate exchange, ICE/STUN-style NAT traversal,
  QUIC, WebRTC data channels and opt-in peer relays.

## No-server objective and honest constraints

Direct P2P cannot be guaranteed between every pair of devices. NAT, CGNAT,
firewalls and mobile carrier policies can prevent inbound reachability. A
serverless-first network can use globally routable IPv6 or direct hole punching
where supported. If neither endpoint can be reached, an optional community
relay or user-operated peer may be needed. That relay is not a mandatory
central ORBITA service, but it is still an intermediary.

The internet itself continues to depend on ISP and routing infrastructure.
The product removes mandatory application backend hosting; it does not remove
the underlying internet.

## Current implementation scope

The 0.2 SDK provides persistent identities, signed message envelopes, explicit
peer trust, an authenticated ephemeral key exchange, directional AES-256-GCM
transport encryption, a direct TCP node, topic subscriptions, encrypted
delivery acknowledgments, signed LAN multicast discovery with persistent
SQLite peer records, and a localhost HTTP bridge. It is an experimental
developer preview. It does not yet implement NAT traversal, automatic global
discovery, native mobile runtimes, browser transports, automatic app
interception, file sync, CRDT replication, persistent replay protection or a
security audit. Do not market those as completed.

## Security work required before production

- Persist replay protection and add connection quotas/backpressure.
- Add schema/version negotiation and strict application payload schemas.
- Add cross-platform interoperability and network-failure tests.
- Add fuzzing, threat modeling, cryptographic protocol review and independent
  security audit.
