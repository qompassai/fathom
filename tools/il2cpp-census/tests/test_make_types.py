"""Generator regression tests: one test per cured defect class.

Run: python3 -m unittest discover -s tests -v   (from tools/il2cpp-census/)
"""
import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import make_types  # noqa: E402

FIX = HERE / "fixtures"


class MiniDumpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.types, cls.manifest = make_types.generate(str(FIX / "mini_dump.cs"))
        cls.host = dict(cls.types["Host"])

    def test_attribute_stacking(self):
        # [SerializeField] is NOT the line directly above the field
        # ([RangeAttribute] intervenes): the field must still be found.
        self.assertIn("stackedAttr", self.host)
        self.assertEqual(self.host["stackedAttr"], "System.Single")

    def test_nested_enum_maps_to_int32(self):
        # Host.Mode is a nested enum declared with a dotted name.
        self.assertEqual(self.host["mode"], "System.Int32")

    def test_enum_underlying_type(self):
        self.assertEqual(self.host["small"], "System.Byte")

    def test_nonserializable_class_not_inlined(self):
        self.assertNotIn("notSer", self.host)
        self.assertNotIn("notSerArr", self.host)

    def test_nonserializable_struct_not_inlined(self):
        self.assertNotIn("notSerStruct", self.host)

    def test_serializable_inlines_present(self):
        self.assertEqual(self.host["ser"], "SerInline")
        self.assertEqual(self.host["serStruct"], "SerStruct")

    def test_builtins_mapped(self):
        self.assertEqual(self.host["tint"], "UnityEngine.Color")
        self.assertEqual(self.host["grad"], "UnityEngine.Gradient")
        self.assertEqual(self.host["curve"],
                         "UnityEngine.ParticleSystem.MinMaxCurve")
        for name in ("UnityEngine.Color", "UnityEngine.Gradient",
                     "UnityEngine.ParticleSystem.MinMaxCurve",
                     "UnityEngine.AnimationCurve", "UnityEngine.Keyframe"):
            self.assertIn(name, self.types)

    def test_readonly_excluded(self):
        self.assertNotIn("frozen", self.host)

    def test_nonserialized_and_hidden_excluded(self):
        self.assertNotIn("skipped", self.host)
        self.assertNotIn("hidden", self.host)

    def test_base_fields_included_first(self):
        self.assertEqual(self.types["Host"][0], ["baseField", "System.Int32"])

    def test_empty_class_emitted(self):
        # "No layout" and "empty layout" must be distinguishable.
        self.assertIn("Empty", self.types)
        self.assertEqual(self.types["Empty"], [])

    def test_exclusions_are_manifest_recorded(self):
        decisions = {(f["class"], f["field"]): f["decision"]
                     for f in self.manifest["fields"] if "field" in f}
        self.assertEqual(decisions[("Host", "notSer")],
                         "excluded:type-not-serializable")
        self.assertEqual(decisions[("Host", "frozen")],
                         "excluded:readonly-not-serialized")
        self.assertEqual(decisions[("Host", "skipped")],
                         "excluded:nonserialized-attribute")
        self.assertEqual(decisions[("Host", "hidden")],
                         "excluded:not-public-no-serializefield")


class YushaLayoutTests(unittest.TestCase):
    """The proven Yusha layouts, byte-for-byte at the field-list level."""

    @classmethod
    def setUpClass(cls):
        cls.types = json.loads((FIX / "types_yusha.json").read_text())

    def test_light2d_25_fields(self):
        names = [f for f, _ in self.types[
            "UnityEngine.Experimental.Rendering.Universal.Light2D"]]
        self.assertEqual(names, [
            "m_LightType", "m_BlendStyleIndex", "m_FalloffIntensity",
            "m_Color", "m_Intensity", "m_LightVolumeOpacity",
            "m_ApplyToSortingLayers", "m_LightCookieSprite", "m_UseNormalMap",
            "m_LightOrder", "m_AlphaBlendOnOverlap", "m_ShadowIntensity",
            "m_ShadowVolumeIntensity", "m_PointLightInnerAngle",
            "m_PointLightOuterAngle", "m_PointLightInnerRadius",
            "m_PointLightOuterRadius", "m_PointLightDistance",
            "m_PointLightQuality", "m_ShapeLightParametricSides",
            "m_ShapeLightParametricAngleOffset", "m_ShapeLightParametricRadius",
            "m_ShapeLightFalloffSize", "m_ShapeLightFalloffOffset", "m_ShapePath"])
        d = dict(self.types["UnityEngine.Experimental.Rendering.Universal.Light2D"])
        self.assertEqual(d["m_Color"], "UnityEngine.Color")
        self.assertEqual(d["m_LightType"], "System.Int32")
        self.assertEqual(d["m_PointLightQuality"], "System.Int32")

    def test_dil_displayer_layout(self):
        self.assertEqual(self.types["Dil_Displayer"], [
            ["cnType", "System.Int32"], ["STex", "PPtr"], ["DTex", "PPtr"],
            ["SpDP", "PPtr"], ["SpRDP", "PPtr"], ["DigPnl", "PPtr"],
            ["RDigPnl", "PPtr"], ["Rskp", "System.Boolean"],
            ["enddig", "System.Boolean"], ["Rendig", "System.Boolean"]])

    def test_txtwrt_empty_layout_present(self):
        self.assertEqual(self.types["TxtWrt"], [])


if __name__ == "__main__":
    unittest.main()
