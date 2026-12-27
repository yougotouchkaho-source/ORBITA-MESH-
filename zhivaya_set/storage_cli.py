from __future__ import annotations
import argparse, json, os
from pathlib import Path
from .storage import KopiaBackend, seaweedfs_probes, StorageError
from .control import ControlPlaneError, load_config, append_audit, verify_audit
from .scheduler import SchedulerError, run_due_jobs

def main():
    parser=argparse.ArgumentParser(prog="bunker-storage", description="Digital Bunker storage and control plane")
    sub=parser.add_subparsers(dest="action", required=True)
    sub.add_parser("status", help="Read repository inventory and endpoint reachability")
    snap=sub.add_parser("snapshot", help="Create a Kopia snapshot of an existing directory")
    snap.add_argument("source"); snap.add_argument("--description", default="")
    verify=sub.add_parser("verify", help="Verify snapshot content (downloads repository data)")
    verify.add_argument("--percent", type=int, default=1)
    control=sub.add_parser("control", help="Validate topology and inspect the operator journal")
    csub=control.add_subparsers(dest="control_action", required=True)
    validate=csub.add_parser("validate"); validate.add_argument("config")
    audit=csub.add_parser("audit-verify"); audit.add_argument("--journal", default="/var/lib/digital-bunker/audit.jsonl")
    record=csub.add_parser("audit-record"); record.add_argument("event_type"); record.add_argument("--details", default="{}")
    record.add_argument("--journal", default="/var/lib/digital-bunker/audit.jsonl")
    schedule=sub.add_parser("schedule", help="Run due primary-repository backup jobs")
    schedule.add_argument("config"); schedule.add_argument("--state", default="/var/lib/digital-bunker/scheduler.json")
    schedule.add_argument("--journal", default="/var/lib/digital-bunker/audit.jsonl")
    schedule.add_argument("--dry-run", action="store_true")
    args=parser.parse_args()
    try:
        if args.action=="schedule":
            config=json.loads(Path(args.config).read_text(encoding="utf-8"))
            result=run_due_jobs(config,args.state,args.journal,dry_run=args.dry_run,connected_target_id=os.environ.get("BUNKER_KOPIA_TARGET_ID"))
            print(json.dumps(result,ensure_ascii=False,indent=2))
            return 0 if all(j["status"] != "failed" for j in result["jobs"]) else 1
        if args.action=="control":
            if args.control_action=="validate":
                print(json.dumps(load_config(args.config),ensure_ascii=False,indent=2))
            elif args.control_action=="audit-verify":
                print(json.dumps(verify_audit(args.journal),ensure_ascii=False,indent=2))
            else:
                details=json.loads(args.details)
                if not isinstance(details,dict): raise ControlPlaneError("--details must be a JSON object")
                event=append_audit(args.journal,args.event_type,details)
                print(json.dumps({"recorded":True,"hash":event["hash"]},indent=2))
            return 0
        backend=KopiaBackend()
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
    except (StorageError, ControlPlaneError, SchedulerError, ValueError, OSError) as exc:
        parser.exit(2, f"ERROR: {exc}\\n")
    return 0

if __name__=="__main__": raise SystemExit(main())
