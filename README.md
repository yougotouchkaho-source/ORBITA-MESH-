# ORBITA — Universal P2P Connectivity Layer

**Developer preview 0.2.0.** ORBITA is being rebuilt as an application-to-application peer-to-peer connectivity layer, not as a messenger.

The repository contains two distinct pieces:
- orbita.py: the earlier experimental LAN messaging CLI (0.1.4).
- orbita_sdk/: the new universal P2P SDK foundation (0.2.0).

## What the 0.2 SDK provides

- Persistent local Ed25519 node identities and SHA-256 fingerprints.
- Signed, versioned message envelopes with application ID, topic, timestamp and message ID.
- Explicit trust by exchanging peer fingerprints.
- A direct TCP node with topic subscriptions and bounded frames.
- Signed receiver acknowledgments bound to the message ID and expected peer identity.
- A token-protected localhost HTTP bridge for legacy software that can call a local endpoint.
- An example plus unit and direct TCP integration tests.

## Install

Python 3.10+:

    python -m venv .venv
    # Windows: .venv\Scripts\activate
    # Linux/macOS: source .venv/bin/activate
    pip install -e .

## Embed the SDK in an application

    import asyncio
    from pathlib import Path
    from orbita_sdk import NodeIdentity, OrbitaNode

    async def main():
        identity = NodeIdentity.load_or_create(Path.home() / ".myapp" / "orbita.key")
        node = OrbitaNode(identity, app_id="com.example.myapp")
        node.subscribe("presence.update", lambda message: print(message.payload))
        port = await node.start(port=47831)
        print("ORBITA fingerprint:", node.fingerprint, "port:", port)
        # Exchange fingerprints and connection addresses through a trusted channel.
        # node.trust(remote_fingerprint)
        # await node.send(peer, "presence.update", {"online": True})
        await asyncio.Event().wait()

    asyncio.run(main())

A minimal example is in examples/two_nodes.py.

## Legacy application bridge

The bridge exposes a loopback-only HTTP endpoint for applications that cannot
embed the Python SDK but can make a local HTTP request. It is not a transparent
packet interceptor. The application must explicitly call it. Use a random
secret token and never expose the bridge on a public interface.

## Compatibility strategy

- Website downloads: supported when the downloaded app embeds the SDK, calls
  the local bridge, or has a compatible adapter.
- Windows/Linux/macOS: SDK integration is possible; native runtimes and
  packaging are future work.
- Android/iOS: native SDK bindings are future work and remain subject to
  platform sandbox and background-network restrictions.
- Browser apps: a browser transport (WebRTC/WebTransport) and browser SDK
  are future work; browser security and permission rules apply.
- Games and existing software: integration requires an SDK, plugin, mod,
  documented extension API, or compatible adapter. ORBITA cannot silently
  make arbitrary closed-source apps network-compatible.

## Important limits — not production-ready

The 0.2 transport is a signed-message TCP prototype. It does not yet
provide encrypted transport sessions, internet-wide discovery, NAT traversal,
automatic relay, IPv6 candidate exchange, mobile runtimes, browser transports,
file sync, CRDT replication, or a security audit. Message contents are not
encrypted by this SDK transport. Do not use it for sensitive production traffic
or market unimplemented capabilities as completed.

Direct P2P cannot be guaranteed through every NAT, CGNAT or firewall. A
serverless-first network can use globally reachable IPv6 or direct hole punching
where possible. If both endpoints are unreachable, an optional community relay
or user-operated peer may be required. The internet's ISP and routing
infrastructure remains necessary.

## Development checks

    python -m unittest discover -s tests -v

This is an experimental developer preview, not a finished commercial product.
