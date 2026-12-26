from __future__ import annotations

import argparse
import json
from pathlib import Path

from .vault import Vault


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="zhivaya", description="Живая сеть — encrypted folder snapshots")
    parser.add_argument("--vault", default="./.zhivaya-vault", help="Encrypted vault directory")
    parser.add_argument("--key", default="./.zhivaya-key", help="AES-256 key file; keep it safe")
    commands = parser.add_subparsers(dest="command", required=True)
    snap = commands.add_parser("snapshot", help="Create an encrypted snapshot of a folder")
    snap.add_argument("folder")
    snap.add_argument("--label", default="")
    restore = commands.add_parser("restore", help="Restore a snapshot into a folder")
    restore.add_argument("snapshot_id")
    restore.add_argument("destination")
    verify = commands.add_parser("verify", help="Verify every chunk in a snapshot")
    verify.add_argument("snapshot_id")
    search = commands.add_parser("search", help="Search file names in snapshot history")
    search.add_argument("query")
    listing = commands.add_parser("list", help="List retained snapshots")
    listing.add_argument("--limit", type=int, default=100)
    return parser


def main() -> int:
    args = _parser().parse_args()
    vault = Vault.open(Path(args.vault), Path(args.key))
    if args.command == "snapshot":
        result = vault.create_snapshot(args.folder, args.label)
        print(json.dumps(result.__dict__, ensure_ascii=False, indent=2))
    elif args.command == "restore":
        count = vault.restore(args.snapshot_id, args.destination)
        print(f"Восстановлено файлов: {count}")
    elif args.command == "verify":
        print(json.dumps(vault.verify_snapshot(args.snapshot_id), ensure_ascii=False, indent=2))
    elif args.command == "search":
        print(json.dumps(vault.search_names(args.query), ensure_ascii=False, indent=2))
    elif args.command == "list":
        print(json.dumps([item.__dict__ for item in vault.list_snapshots(args.limit)],
                         ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
