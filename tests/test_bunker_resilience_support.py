import tempfile, unittest
from pathlib import Path
from zhivaya_set.dashboard import BunkerDemo
from zhivaya_set.health import inspect_health
from zhivaya_set.runbook import build_continuity_runbook
from zhivaya_set.diagnostics import build_diagnostic_bundle

class ResilienceSupportTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.app=BunkerDemo(Path(self.temp.name))
    def tearDown(self): self.temp.cleanup()
    def test_health_is_read_only_and_reports_missing_snapshot(self):
        before=list(self.app.vault.list_snapshots()); result=inspect_health(self.app)
        self.assertIn(result["status"],("healthy","attention","critical"))
        self.assertTrue(any(x["name"]=="Свежесть резервной копии" for x in result["checks"]))
        self.assertEqual(before,list(self.app.vault.list_snapshots()))
    def test_runbook_is_checklist_only(self):
        plan=build_continuity_runbook({"status":"attention"},False,True)
        self.assertFalse(plan["automatic_actions"])
        self.assertTrue(any(x["priority"]=="critical" for x in plan["actions"]))
    def test_report_excludes_business_content(self):
        health=inspect_health(self.app); plan=build_continuity_runbook(health,True,False)
        report=build_diagnostic_bundle(health,plan,self.app.state())
        self.assertNotIn("bunker.key",str(report)); self.assertNotIn("operations.sqlite3",str(report))
        self.assertIn("privacy",report)

if __name__=="__main__": unittest.main()
