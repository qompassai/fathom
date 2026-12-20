"""Determinism digest for the stage-1 solver: runs the full-feature
scenario (Local Bend + XPBD stretch + self-collision + mesh collision
+ gust wind + moving/rotating root) and prints one SHA-256 over the
whole 240-frame trajectory. Two separate process runs must print the
same digest. Run: python3 tests/demo_digest.py [module_dir]
"""

import hashlib
import importlib.util
import math
import os
import struct
import sys

_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..")
_spec = importlib.util.spec_from_file_location(
    "gn_physics", os.path.join(_dir, "physics.py"))
phys = importlib.util.module_from_spec(_spec)
sys.modules["gn_physics"] = phys
_spec.loader.exec_module(phys)

rest = [(0.35 * i, 0.05 * math.sin(i * 1.3), 0.0) for i in range(9)]
sim = phys.BoneChainSolver(rest, phys.ChainParams(
    shape_mode="LOCAL", softness=0.63, stiffness=1.0, mass=1.2,
    damping=0.3, pose_attraction=0.2, stretch=0.3, drag=0.8,
    self_collision=True, self_radius=0.05, skip_neighbors=2,
    forces_enabled=True, force_mode="WIND", force_strength=5.0,
    force_gust=0.5, force_frequency=2.0,
    substeps=2, iterations=12))
floor = [((-5.0, -5.0, -0.6), (5.0, -5.0, -0.6), (5.0, 5.0, -0.6)),
         ((-5.0, -5.0, -0.6), (5.0, 5.0, -0.6), (-5.0, 5.0, -0.6))]
acc = hashlib.sha256()
frames = 0
for f in range(240):
    t = f / 60.0
    root = phys.Transform(
        pos=(0.2 * math.sin(t * 0.7), 0.1 * math.cos(t * 0.7), 0.0),
        rot=phys.rotation_axis_angle((0.0, 0.0, 1.0),
                                     0.1 * math.sin(t * 0.5)))
    pos = sim.step(1.0 / 60.0, root, time=t, colliders=floor,
                   force_direction=(0.3, 0.0, 1.0))
    flat = [c for p in pos for c in p]
    acc.update(struct.pack("<%dd" % len(flat), *flat))
    frames += 1
print(f"frames={frames} trajectory_sha256={acc.hexdigest()}")
