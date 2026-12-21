"""Gate (b): Blender headless fixture test for estate_bone_dynamics.

Run: /opt/Blender/bin/blender --background --factory-startup \
        --python blender_fixture_test.py -- <pkg_parent_dir>

Builds an armature with a 3-bone horizontal chain (dyn_00..dyn_02),
bakes 48 frames with the add-on operator, and asserts that evaluated
bone head/tail positions at frames 10/24/48 match an independent
core.ChainSim run on identical rest positions, parameters and root
sequence to <= 1e-4 (SPEC.md gate b).
"""

import importlib.util
import os
import sys

import bpy
from mathutils import Vector

argv = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
PKG_PARENT = argv[0] if argv else "."
sys.path.insert(0, PKG_PARENT)

import estate_bone_dynamics as ebd  # noqa: E402

# Independent core (loaded by path, same module the add-on wraps).
_spec = importlib.util.spec_from_file_location(
    "ebd_core", os.path.join(PKG_PARENT, "estate_bone_dynamics", "core.py")
)
core = importlib.util.module_from_spec(_spec)
sys.modules["ebd_core"] = core
_spec.loader.exec_module(core)

FAILURES = []


def check(name, ok, detail):
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)
    if not ok:
        FAILURES.append(name)


# --- Fixture rig ------------------------------------------------------
bpy.ops.wm.read_factory_settings(use_empty=True)
arm_data = bpy.data.armatures.new("FixtureArm")
arm_obj = bpy.data.objects.new("FixtureArm", arm_data)
bpy.context.collection.objects.link(arm_obj)
bpy.context.view_layer.objects.active = arm_obj

SEG = 0.5
Z = 2.0
NAMES = ["dyn_00", "dyn_01", "dyn_02"]
bpy.ops.object.mode_set(mode="EDIT")
for i, name in enumerate(NAMES):
    eb = arm_data.edit_bones.new(name)
    eb.head = (i * SEG, 0.0, Z)
    eb.tail = ((i + 1) * SEG, 0.0, Z)
    if i > 0:
        eb.parent = arm_data.edit_bones[NAMES[i - 1]]
        eb.use_connect = True
bpy.ops.object.mode_set(mode="POSE")

scene = bpy.context.scene
scene.frame_start = 1
scene.frame_end = 48
scene.render.fps = 24
scene.render.fps_base = 1.0

ebd.register()
props = scene.estate_bone_dynamics
props.pattern = "dyn_*"
props.collection = ""
props.gravity_scale = 1.0
props.damping = 0.5
props.anchor_strength = 0.1
props.stiffness_iterations = 50
props.immobile = 0.0
props.substeps = 1

result = bpy.ops.object.estate_bone_dynamics_bake()
check("bake_operator", result == {"FINISHED"}, f"operator returned {result}")

# --- Independent core run --------------------------------------------
rest = [(i * SEG, 0.0, Z) for i in range(4)]
params = core.ChainParams(
    gravity_scale=1.0, damping=0.5, anchor_strength=0.1,
    stiffness_iterations=50, immobile=0.0,
)
sim = core.ChainSim(rest, params)
sim.reset(root=rest[0])
dt = 1.0 / 24.0
history = {}
for frame in range(1, 49):
    positions = sim.step(dt, rest[0])
    if frame in (10, 24, 48):
        history[frame] = positions

# --- Compare evaluated pose ------------------------------------------
for frame, positions in sorted(history.items()):
    scene.frame_set(frame)
    bpy.context.view_layer.update()
    max_err = 0.0
    for i, name in enumerate(NAMES):
        pb = arm_obj.pose.bones[name]
        head = Vector(pb.head)
        tail = Vector(pb.tail)
        max_err = max(max_err, (head - Vector(positions[i])).length)
        max_err = max(max_err, (tail - Vector(positions[i + 1])).length)
    check(f"frame_{frame}_positions", max_err <= 1e-4,
          f"max head/tail error vs core sim {max_err:.3e} (tol 1e-4)")

# Keyframes actually exist on the action.
action = arm_obj.animation_data.action if arm_obj.animation_data else None
n_curves = 0
if action is not None:
    if hasattr(action, "fcurves"):
        n_curves = len(action.fcurves)
    else:  # Blender 5.x layered actions
        for layer in action.layers:
            for strip in layer.strips:
                cb = getattr(strip, "channelbag", None)
                if callable(cb):
                    slot = arm_obj.animation_data.action_slot if arm_obj.animation_data else None
                    cb = cb(slot) if slot is not None else None
                if cb is not None:
                    n_curves += len(cb.fcurves)
check("keyframes_present", n_curves > 0, f"action fcurves: {n_curves}")

print("RESULT:", "ALL PASS" if not FAILURES else f"FAILURES: {FAILURES}", flush=True)
sys.exit(1 if FAILURES else 0)
