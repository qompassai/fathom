"""Exact-consumption regression: generated layouts must consume known
real payloads byte-for-byte. Fixtures are real serialized payloads from
the Yusha bundle census (payloads_yusha.jsonl: Assembly-CSharp
MonoBehaviours; payloads_light2d.jsonl: URP Light2D raw payloads),
walked with il2cpp_mb_values.Walker.

The full-corpus gate (1,695/1,695 game payloads + 906/906 Light2D)
runs seat-side against the full census files; see
census-layout-generator-cure-20261224/RECORD.md. This suite carries a
representative sample of every class family that carried a defect.
"""
import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from il2cpp_mb_values import Walker  # noqa: E402

FIX = HERE / "fixtures"


class ExactConsumptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.types = json.loads((FIX / "types_yusha.json").read_text())
        cls.walker = Walker(cls.types)

    def check_file(self, name):
        n = 0
        for line in (FIX / name).read_text().splitlines():
            r = json.loads(line)
            data = bytes.fromhex(r["data_hex"])
            _, off = self.walker.walk_consumed(r["class"], data)
            self.assertEqual(off, len(data),
                             f"{r['class']} path_id={r['path_id']}: "
                             f"consumed {off} of {len(data)}")
            n += 1
        return n

    def test_yusha_payloads_exact(self):
        self.assertGreater(self.check_file("payloads_yusha.jsonl"), 150)

    def test_light2d_payloads_exact(self):
        self.assertEqual(self.check_file("payloads_light2d.jsonl"), 32)

    def test_dialog_values_land(self):
        # Semantic spot-check on top of byte exactness: the first
        # Dil_Displayer payload's PPtrs resolve as lane 2 proved.
        for line in (FIX / "payloads_yusha.jsonl").read_text().splitlines():
            r = json.loads(line)
            if r["class"] != "Dil_Displayer":
                continue
            fields, _ = self.walker.walk_consumed(
                "Dil_Displayer", bytes.fromhex(r["data_hex"]))
            self.assertEqual(fields["cnType"], 0)
            self.assertIn(fields["SpDP"]["m_PathID"], (0, 4719))
            break


if __name__ == "__main__":
    unittest.main()
