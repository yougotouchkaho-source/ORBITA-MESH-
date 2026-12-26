from __future__ import annotations
import argparse, os
from .storage import KopiaBackend, seaweedfs_probes, StorageError

def main():
    parser=argparse.ArgumentParser(prog="bunker-storage", description="Digital Bunker Kopia/SeaweedFS operations")
    sub=parser.add_subparsers(dest="action", required=True)
    sub.add_parser("status", help="Read repository inventory and endpoint reachability")
    snap=sub.add_parser("snapshot", help="Create a Kopia snapshot of an existing directory")
    snap.add_argument("source"); snap.add_argument("--description", default="")
    verify=sub.add_parser("verify", help="Verify snapshot content (downloads repository data)")
    verify.add_argument("--percent", type=int, default=1)
    args=parser.parse_args(); backend=KopiaBackend()
    try:
        if args.action=="status":
            print("Kopia version:", backend.version())
            print("Repository:", backend.repository_status())
            print("Snapshots:", backend.snapshot_list())
            master=os.environ.get("SEAWEEDFS_MASTER_URL","")
            s3=os.environ.get("SEAWEEDFS_S3_ENDPOINT","")
            if master or s3:
                for p in seaweedfs_probes(master,s3):
                    print(f"{p.name}: reachable={p.reachable} status={p.status_code} ({p.detail})")
            else: print("SeaweedFS endpoints are not configured.")
        elif args.action=="snapshot": print(backend.create_snapshot(args.source,args.description))
        elif args.action=="verify": print(backend.verify(args.percent))
    except (StorageError, ValueError, OSError) as exc:
        parser.exit(2, f"ERROR: {exc}\n")
    return 0

if __name__=="__main__": raise SystemExit(main())
