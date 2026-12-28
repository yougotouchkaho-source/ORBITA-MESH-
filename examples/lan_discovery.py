"""Discover signed ORBITA peers on the same IPv4 LAN."""
import asyncio
from pathlib import Path

from orbita_sdk import LocalDiscovery, NodeIdentity, PeerBook


async def main():
    root = Path.home() / ".orbita"
    identity = NodeIdentity.load_or_create(root / "node.ed25519")
    book = PeerBook(root / "peers.sqlite3")

    def on_peer(peer):
        print(
            "Discovered:",
            peer.fingerprint,
            peer.host,
            peer.port,
            peer.app_id,
        )

    discovery = LocalDiscovery(
        identity=identity,
        app_id="com.example.myapp",
        listen_port=47831,
        peer_book=book,
        interval=15,
        on_peer=on_peer,
    )
    await discovery.start()
    print("LAN discovery active. Press Ctrl+C to stop.")
    try:
        await asyncio.Event().wait()
    finally:
        await discovery.close()
        book.close()


if __name__ == "__main__":
    asyncio.run(main())
