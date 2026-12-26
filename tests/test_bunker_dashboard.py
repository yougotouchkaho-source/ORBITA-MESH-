import tempfile
import unittest
from pathlib import Path

from zhivaya_set.dashboard import BunkerDemo


class BunkerDemoTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.demo = BunkerDemo(self.root)

    def tearDown(self):
        self.temp.cleanup()

    def test_dashboard_state_labels_unimplemented_capabilities(self):
        state = self.demo.state()
        self.assertEqual(state["mode"], "LOCAL_DEMO")
        self.assertEqual(state["core"], "running")
        self.assertEqual(state["capabilities"]["offline_mode"], "simulated")
        self.assertEqual(state["capabilities"]["cluster_failover"], "not_implemented")

    def test_snapshot_is_encrypted_and_verifiable(self):
        result = self.demo.create_snapshot("unit test")
        self.assertTrue(result["verification"]["valid"])
        self.assertEqual(result["verification"]["files"], 5)

    def test_restore_rolls_back_local_business_database_together_with_files(self):
        task = self.demo.operations.create_task("Контрольная задача", "Диспетчер")
        self.demo.create_snapshot("Снимок состояния предприятия")
        self.demo.operations.set_task_status(task["id"], "done")
        self.demo.restore_latest()
        saved = next(x for x in self.demo.operations.dashboard()["tasks"] if x["id"] == task["id"])
        self.assertEqual(saved["status"], "open")

    def test_internet_toggle_is_only_a_demo_flag(self):
        before = self.demo.state()["internet_available"]
        result = self.demo.toggle_internet()
        self.assertIn("симуляция", result["message"])
        self.assertNotEqual(before, self.demo.state()["internet_available"])

    def test_demo_incident_restores_only_workspace_file(self):
        target = self.demo.workspace / "Производство" / "сменное_задание.txt"
        original = target.read_text(encoding="utf-8")
        self.demo.simulate_attack()
        self.assertIn("DEMO INCIDENT", target.read_text(encoding="utf-8"))
        self.demo.restore_latest()
        self.assertEqual(target.read_text(encoding="utf-8"), original)
        self.assertFalse(self.demo.incident_active)

    def test_failed_restore_keeps_live_workspace_unchanged(self):
        original = (self.demo.workspace / "Производство" / "сменное_задание.txt").read_text(encoding="utf-8")
        self.demo.create_snapshot("before failed restore")
        target = self.demo.workspace / "Производство" / "сменное_задание.txt"
        target.write_text("live data", encoding="utf-8")
        original_restore = self.demo.vault.restore
        def fail_restore(snapshot_id, destination):
            raise OSError("simulated restore I/O failure")
        self.demo.vault.restore = fail_restore
        try:
            with self.assertRaises(OSError):
                self.demo.restore_latest()
        finally:
            self.demo.vault.restore = original_restore
        self.assertEqual(target.read_text(encoding="utf-8"), "live data")


if __name__ == "__main__":
    unittest.main()
