# ЦИФРОВОЙ БУНКЕР — локальная демонстрация автономности предприятия

В этой ветке поверх ORBITA SDK развивается отдельный прототип «Цифровой бункер». Это не просто файловое облако: целевая концепция — автономная цифровая инфраструктура предприятия, способная сохранять критические данные и поддерживать локальные процессы при потере внешней связи и других сбоях.

## Запуск демонстрации

Python 3.10+:

    pip install -e .
    python bunker.py demo

Откройте в браузере адрес, который появится в терминале (по умолчанию http://127.0.0.1:8000). Данные создаются в ./bunker-demo-data. Панель доступна только на loopback-интерфейсе по умолчанию.

Панель демонстрирует реальные операции локального зашифрованного хранилища:
- создание зашифрованной контрольной точки;
- проверку целостности снимка;
- восстановление файлов из снимка;
- журнал событий и историю контрольных точек.

Также есть учебные сценарии: переключение флага внешнего интернета и имитация изменения одного тестового файла. Эти сценарии не отключают реальную сеть и не проводят настоящую кибератаку. Они работают только с тестовой папкой демонстрации.

## Честные границы прототипа

Сейчас это демонстрационный локальный контур. Кластерная отказоустойчивость, автоматическое переключение на резервный узел, независимое питание, промышленное управление, интеграции с ERP/SCADA/1С/AD, полноценная сегментация сети и сертификация ещё не реализованы. Панель явно помечает эти функции как отсутствующие или требующие оборудования. Не использовать как средство защиты реального предприятия.

ORBITA остаётся отдельным P2P-транспортным SDK. «Цифровой бункер» использует его экспериментальную репликацию как задел для будущего межузлового слоя.

---

# ORBITA — Universal P2P Connectivity Layer

**Developer preview 0.2.0.** ORBITA is an application-to-application peer-to-peer connectivity layer, not a messenger or hosted backend.

The repository keeps the earlier experimental LAN CLI in orbita.py and the new SDK in orbita_sdk/.

## SDK capabilities implemented in this preview

- Persistent local Ed25519 identities and SHA-256 fingerprints.
- Signed, versioned message envelopes with application ID, topic, timestamp and message ID.
- Explicit peer trust through out-of-band fingerprint exchange.
- Signed ephemeral X25519 handshake, transcript binding and HKDF-SHA256 session key derivation.
- Directional AES-256-GCM encryption and authentication for message and acknowledgment frames.
- Direct TCP node with topic subscriptions, bounded frames and in-memory replay checks.
- Signed IPv4 multicast discovery for same-LAN peers, with persistent SQLite peer records.
- Token-protected localhost HTTP bridge for legacy software that explicitly calls a local endpoint.
- Unit tests and a direct TCP integration test, including the encrypted session path.

## Install

Python 3.10+:

    python -m venv .venv
    # Windows: .venv\Scripts\activate
    # Linux/macOS: source .venv/bin/activate
    pip install -e .

## Embed the SDK

    import asyncio
    from pathlib import Path
    from orbita_sdk import NodeIdentity, OrbitaNode

    async def main():
        identity = NodeIdentity.load_or_create(Path.home() / ".myapp" / "orbita.key")
        node = OrbitaNode(identity, app_id="com.example.myapp")
        node.subscribe("presence.update", lambda message: print(message.payload))
        port = await node.start(port=47831)
        print("ORBITA fingerprint:", node.fingerprint, "port:", port)
        # Exchange fingerprints and connection addresses over a trusted channel.
        # node.trust(remote_fingerprint)
        # await node.send(peer, "presence.update", {"online": True})
        await asyncio.Event().wait()

    asyncio.run(main())

See examples/two_nodes.py for a minimal node example and examples/lan_discovery.py for signed LAN discovery.

## Legacy application bridge

The bridge exposes a loopback-only HTTP endpoint for applications that cannot
embed the Python SDK but can make a local HTTP request. It is not a transparent
packet interceptor. The application must explicitly call it. Use a random
secret token and never expose the bridge on a public interface.

## Compatibility strategy

- Website downloads: supported when the downloaded app embeds the SDK, calls
  the local bridge, or has a compatible adapter.
- Windows/Linux/macOS: Python SDK integration is possible; native runtimes and
  packaging are future work.
- Android/iOS: native SDK bindings are future work and remain subject to
  platform sandbox and background-network restrictions.
- Browser apps: a browser transport (WebRTC/WebTransport) and browser SDK
  are future work; browser security and permission rules apply.
- Games and existing software: integration requires an SDK, plugin, mod,
  documented extension API, or compatible adapter. Arbitrary closed-source
  apps cannot be made compatible transparently.

## Important limits — not production-ready

The current encrypted transport is a direct TCP prototype. It does not yet
provide NAT traversal, internet-wide discovery, automatic relay, IPv6 candidate
exchange, native mobile runtimes, browser transports, file sync, CRDT
replication, persistent replay protection, resource quotas, or an independent
security audit. LAN multicast discovery is limited to the local IPv4 multicast
domain and can be blocked by Wi-Fi isolation, firewalls or network equipment. The handshake uses ephemeral X25519 keys authenticated by
trusted Ed25519 identities; this implementation is experimental and has not
been independently reviewed. Do not use it for sensitive production workloads.

Direct P2P cannot be guaranteed through every NAT, CGNAT or firewall. A
serverless-first network can use globally reachable IPv6 or direct hole punching
where possible. If both endpoints are unreachable, an optional community relay
or user-operated peer may be required. The internet's ISP and routing
infrastructure remains necessary.

## Development checks

    python -m unittest discover -s tests -v

This is an experimental developer preview, not a finished commercial product.
