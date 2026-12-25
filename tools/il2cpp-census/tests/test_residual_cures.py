"""Residual-cure tests (2026-12-24): generic type resolution
(defect G) and enum underlying types from value__ (defect H).

The Yusha corpus itself is the primary evidence for H -- it carries
31 non-int32-backed enums, all with value__ lines in dump.cs -- but
no walked Yusha class uses one, so the end-to-end sizing proof here
is a synthetic fixture, named as such: EnumPair packs a byte-backed
enum in front of an int32, a layout the old blanket-Int32 generator
would have sized 4 bytes too wide.
"""
import pathlib
import struct
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import make_types  # noqa: E402
from il2cpp_mb_values import Walker  # noqa: E402

FIX = HERE / "fixtures"


class ResidualFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.types, cls.manifest = make_types.generate(
            str(FIX / "residual_dump.cs"))
        cls.host = dict(cls.types["ResidualHost"])
        cls.decisions = {(f["class"], f["field"]): f["decision"]
                         for f in cls.manifest["fields"] if "field" in f}

    # --- defect H: enum underlying types from value__ ---

    def test_enum_underlying_from_value_field(self):
        self.assertEqual(self.host["kind"], "System.Byte")
        self.assertEqual(self.host["big"], "System.Int64")

    def test_enum_provenance_recorded(self):
        prov = {e["enum"]: e for e in self.manifest["enum_underlying"]}
        self.assertEqual(prov["ByteByValue"]["underlying"], "System.Byte")
        self.assertEqual(prov["ByteByValue"]["source"], "value__")
        self.assertEqual(prov["LongByValue"]["underlying"], "System.Int64")
        self.assertEqual(prov["LongByValue"]["source"], "value__")

    def test_byte_enum_payload_consumption(self):
        # EnumPair = ByteByValue kind (1 byte) + int32 after (aligned
        # to 4): 8 bytes total. Under the old Int32 assumption the
        # walker would consume 4 + 4 with the wrong split and the
        # values would land wrong even where totals agreed.
        buf = struct.pack("<B", 2) + b"\x00" * 3 + struct.pack("<i", 7)
        fields, off = Walker(self.types).walk_consumed("EnumPair", buf)
        self.assertEqual(off, len(buf))
        self.assertEqual(fields, {"kind": 2, "after": 7})

    # --- defect G: generics ---

    def test_generic_instantiation_layout_built(self):
        self.assertEqual(self.host["boxed"], "RefBox<float>")
        self.assertEqual(self.types["RefBox<float>"],
                         [["id", "System.Int32"], ["value", "System.Single"]])

    def test_generic_instantiation_payload_consumption(self):
        buf = struct.pack("<if", 5, 1.5)
        fields, off = Walker(self.types).walk_consumed("RefBox<float>", buf)
        self.assertEqual(off, len(buf))
        self.assertEqual(fields["id"], 5)
        self.assertAlmostEqual(fields["value"], 1.5)

    def test_open_generic_definition_not_emitted(self):
        self.assertNotIn("RefBox", self.types)
        self.assertEqual(self.manifest["classes_skipped"]["RefBox"],
                         "generic-definition-no-standalone-layout")

    def test_generic_interface_is_pptr(self):
        self.assertEqual(self.host["watcher"], "PPtr")

    def test_nonserializable_generic_definition_gated(self):
        self.assertNotIn("bag", self.host)
        self.assertEqual(self.decisions[("ResidualHost", "bag")],
                         "excluded:type-not-serializable")

    def test_pointer_field_excluded_with_proof(self):
        self.assertNotIn("raw", self.host)
        self.assertEqual(self.decisions[("ResidualHost", "raw")],
                         "excluded:pointer-not-serialized-by-unity")
        self.assertIn("excluded:pointer-not-serialized-by-unity",
                      self.manifest["exclusion_proofs"])

    def test_delegate_fields_excluded(self):
        for f in ("getter", "setter"):
            self.assertNotIn(f, self.host)
            self.assertEqual(self.decisions[("ResidualHost", f)],
                             "excluded:delegate-not-serialized-by-unity")

    def test_nullable_field_excluded(self):
        self.assertNotIn("maybe", self.host)
        self.assertEqual(self.decisions[("ResidualHost", "maybe")],
                         "excluded:nullable-not-serialized-by-unity")

    def test_non_list_collections_excluded(self):
        for f in ("seen", "linked"):
            self.assertNotIn(f, self.host)
            self.assertEqual(self.decisions[("ResidualHost", f)],
                             "excluded:collection-not-serialized-by-unity")

    def test_fixed_buffer_field_excluded(self):
        self.assertNotIn("data", self.host)
        self.assertEqual(self.decisions[("ResidualHost", "data")],
                         "excluded:fixed-buffer-not-serialized-by-unity")

    def test_protected_internal_visibility(self):
        # The compound visibility must not leak into the type string
        # (the TrackAsset.m_Clips defect: "internal List<...>").
        self.assertEqual(self.host["numbers"], "System.Int32[]")

    def test_no_unresolved_no_unknown(self):
        self.assertEqual(self.manifest["unresolved"], [])
        for layout in self.types.values():
            for _, ty in layout:
                self.assertNotIn("Unknown_", ty)


if __name__ == "__main__":
    unittest.main()
