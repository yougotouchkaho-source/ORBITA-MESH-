"""Minimal two-node integration example. Run on two reachable machines."""
import asyncio
from pathlib import Path

from orbita_sdk import NodeIdentity, OrbitaNode, PeerAddress


async def main():
    identity = NodeIdentity.load_or_create(Path.home() / ".orbita" / "example.ed25519")
    node = OrbitaNode(identity, app_id="org.example.demo")
    node.subscribe("demo.ping", lambda msg: print("Received:", msg.payload))
    port = await node.start()
    print("Node fingerprint:", node.fingerprint)
    print("Listening port:", port)
    print("Exchange fingerprints out of band; add the remote fingerprint with node.trust().")
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
