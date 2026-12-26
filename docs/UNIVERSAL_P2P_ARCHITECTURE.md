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
- Message envelope: canonical JSON, app ID, topic, timestamp, message ID,
  sender public key and Ed25519 signature.
- Transport: length-prefixed TCP frames in the initial SDK.
- Delivery: receiver validates size, freshness, trust and signature before
  dispatching a topic handler; sender validates the receiver's signed
  acknowledgment against the expected peer fingerprint and message ID.
- Future transports: IPv6 candidate exchange, ICE/STUN-style NAT traversal,
  QUIC, WebRTC data channels and opt-in peer relays.

## No-server objective and honest constraints

Direct P2P cannot be guaranteed between every pair of devices. NAT, CGNAT,
firewalls and mobile carrier policies can prevent inbound reachability. A
serverless-first product can use globally routable IPv6 or direct hole punching
where supported. If neither endpoint can be reached, an optional community
relay or user-operated peer may be needed. That relay is not a mandatory
central ORBITA service, but it is still an intermediary.

The internet itself continues to depend on ISP and routing infrastructure.
The product removes mandatory application backend hosting; it does not remove
the underlying internet.

## Current implementation scope

The 0.2 SDK provides persistent identities, signed message envelopes, explicit
peer trust, a direct TCP node, topic subscriptions, signed delivery
acknowledgments and a localhost HTTP bridge. Message contents are not encrypted
by this initial SDK transport. It is an experimental developer preview. It
does not yet implement NAT traversal, automatic global discovery, encrypted
transport sessions, native mobile runtimes, browser transports, automatic app
interception, file sync, CRDT replication or a security audit. Do not market
those as completed.

## Security work required before production

- Add mutually authenticated ephemeral key agreement and AEAD-encrypted
  transport sessions.
- Add handshake transcript binding, key rotation and replay persistence.
- Add quotas, backpressure, connection limits and resource accounting.
- Define schema/version negotiation and canonical payload validation.
- Add fuzzing, cross-platform tests, threat modeling and independent audit.
