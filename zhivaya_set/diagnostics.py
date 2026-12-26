from __future__ import annotations
import json
from datetime import datetime,timezone
from pathlib import Path
from typing import Any

def build_diagnostic_bundle(health: dict[str,Any], runbook: dict[str,Any], app_state: dict[str,Any]) -> dict[str,Any]:
    ops=app_state.get("operations",{})
    return {"product":"Цифровой бункер","report_type":"LOCAL_DEMO_DIAGNOSTICS","generated_at":datetime.now(timezone.utc).isoformat(timespec="seconds"),"health":health,"continuity":runbook,"system":{"mode":app_state.get("mode"),"version":app_state.get("version"),"internet_available":app_state.get("internet_available"),"incident_active":app_state.get("incident_active"),"workspace_file_count":app_state.get("workspace",{}).get("files"),"snapshot_count":app_state.get("snapshot_count"),"work_order_count":len(ops.get("work_orders",[])),"task_count":len(ops.get("tasks",[])),"stock_item_count":len(ops.get("stock",[]))},"privacy":{"included":["component statuses","counts","operator checklist"],"excluded":["encryption keys","file contents","task titles","employee names","stock quantities","network credentials","database contents"]}}

def write_diagnostic_report(destination: str|Path, report: dict[str,Any]) -> Path:
    target=Path(destination).expanduser().resolve(); target.parent.mkdir(parents=True,exist_ok=True)
    tmp=target.with_suffix(target.suffix+".tmp")
    tmp.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf-8"); tmp.replace(target)
    return target
