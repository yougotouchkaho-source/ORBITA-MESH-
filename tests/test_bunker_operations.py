import tempfile
import unittest
from pathlib import Path

from zhivaya_set.operations import LocalOperations, OperationsError


class LocalOperationsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.ops = LocalOperations(Path(self.temp.name) / "operations.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def test_seeded_production_and_inventory_are_available(self):
        state = self.ops.dashboard()
        self.assertEqual(len(state["work_orders"]), 2)
        self.assertEqual(len(state["stock"]), 2)

    def test_task_creation_and_status_change_persist(self):
        task = self.ops.create_task("Проверить станок №4", "Механик", "high")
        changed = self.ops.set_task_status(task["id"], "done")
        self.assertEqual(changed["status"], "done")
        saved = next(x for x in self.ops.dashboard()["tasks"] if x["id"] == task["id"])
        self.assertEqual(saved["status"], "done")

    def test_stock_movement_is_transactional_and_audited(self):
        before = self.ops.dashboard()["stock"][0]
        result = self.ops.adjust_stock(before["sku"], -5, "Выдача в производство")
        self.assertEqual(result["quantity"], before["quantity"] - 5)
        state = self.ops.dashboard()
        self.assertTrue(any(x["entity_id"] == before["sku"] for x in state["audit"]))

    def test_production_progress_is_transactional_and_cannot_exceed_plan(self):
        order = self.ops.dashboard()["work_orders"][0]
        result = self.ops.advance_work_order(order["id"], 2)
        self.assertEqual(result["completed_units"], order["completed_units"] + 2)
        with self.assertRaises(OperationsError):
            self.ops.advance_work_order(order["id"], 100000)

    def test_stock_cannot_become_negative(self):
        with self.assertRaises(OperationsError):
            self.ops.adjust_stock("MAT-STEEL", -100000, "Недопустимое списание")

    def test_stock_rejects_non_finite_quantities(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(OperationsError):
                self.ops.adjust_stock("MAT-STEEL", value, "Проверка ввода")

    def test_production_rejects_fractional_and_boolean_units(self):
        order = self.ops.dashboard()["work_orders"][0]
        for value in (1.9, True, float("nan"), float("inf")):
            with self.assertRaises(OperationsError):
                self.ops.advance_work_order(order["id"], value)


if __name__ == "__main__":
    unittest.main()
