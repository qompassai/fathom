"""Gate (a): pure-Python tests of estate_bone_dynamics.core against
analytic expectations from SPEC.md. Run: python3 test_core.py <pkg_parent_dir>
"""

import importlib.util
import math
import os
import sys

# Load core.py directly by path: it must be importable with no bpy present.
_pkg_parent = sys.argv[1] if len(sys.argv) > 1 else "."
_core_path = os.path.join(_pkg_parent, "estate_bone_dynamics", "core.py")
_spec = importlib.util.spec_from_file_location("ebd_core", _core_path)
core = importlib.util.module_from_spec(_spec)
sys.modules["ebd_core"] = core
_spec.loader.exec_module(core)
ChainParams = core.ChainParams
ChainSim = core.ChainSim
assert "bpy" not in sys.modules, "core must not import bpy"

FAILURES = []


def check(name, ok, detail):
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")
    if not ok:
        FAILURES.append(name)


# --- 1. Undamped pendulum period -------------------------------------
# Single segment L=1 hanging along -Z, displaced 5 degrees, damping 0,
# anchor 0. Analytic period T = 2*pi*sqrt(L/g).
L = 1.0
g = 9.81
theta = math.radians(5.0)
rest = [(0.0, 0.0, 0.0), (math.sin(theta) * L, 0.0, -math.cos(theta) * L)]
sim = ChainSim(rest, ChainParams(gravity_scale=1.0, damping=0.0,
                                 anchor_strength=0.0, stiffness_iterations=50))
dt = 1.0 / 240.0
crossings = []
prev_x = rest[1][0]
t = 0.0
for step in range(1, 240 * 6):
    pos = sim.step(dt, (0.0, 0.0, 0.0))
    t = step * dt
    x = pos[1][0]
    if prev_x > 0.0 and x <= 0.0:
        crossings.append(t)
    prev_x = x
    if len(crossings) >= 3:
        break
# Starts at max displacement, so +->- zero crossings recur once per period.
measured_T = crossings[1] - crossings[0]
analytic_T = 2.0 * math.pi * math.sqrt(L / g)
err = abs(measured_T - analytic_T) / analytic_T
check("pendulum_period", err <= 0.02,
      f"measured period {measured_T:.4f}s vs analytic {analytic_T:.4f}s, rel err {err:.4f} (tol 2%)")

# --- 2. Damped decay envelope ----------------------------------------
# Damping rate c: envelope ~ exp(-c*t/2). Fit peak amplitudes.
c = 1.0
sim = ChainSim(rest, ChainParams(gravity_scale=1.0, damping=c,
                                 anchor_strength=0.0, stiffness_iterations=50))
peaks = []  # (t, amplitude angle)
prev_x = rest[1][0]
prev_prev_x = prev_x
for step in range(1, 240 * 8):
    pos = sim.step(dt, (0.0, 0.0, 0.0))
    t = step * dt
    x = pos[1][0]
    if prev_prev_x < prev_x and prev_x >= x and prev_x > 0.001:
        peaks.append((t - dt, prev_x))
    prev_prev_x, prev_x = prev_x, x
    if len(peaks) >= 5:
        break
if len(peaks) >= 3:
    # linear fit of ln(amplitude) vs t
    xs = [p[0] for p in peaks]
    ys = [math.log(p[1]) for p in peaks]
    n = len(xs)
    mx = sum(xs) / n
    my = sum(ys) / n
    slope = sum((xs[i] - mx) * (ys[i] - my) for i in range(n)) / sum((v - mx) ** 2 for v in xs)
    expected = -c / 2.0
    rel = abs(slope - expected) / abs(expected)
    check("damped_envelope", rel <= 0.25,
          f"fitted envelope slope {slope:.4f}/s vs expected {expected:.4f}/s, rel err {rel:.4f} (tol 25%), peaks={len(peaks)}")
else:
    check("damped_envelope", False, f"only {len(peaks)} peaks found")

# --- 3. Root translation followed exactly (saturated stiffness) ------
rest = [(0.0, 0.0, 2.0), (0.5, 0.0, 2.0), (1.0, 0.0, 2.0), (1.5, 0.0, 2.0)]
sim = ChainSim(rest, ChainParams(gravity_scale=0.0, damping=0.0,
                                 anchor_strength=0.0, stiffness_iterations=200,
                                 immobile=0.0))
root = (0.0, 0.0, 2.0)
max_err = 0.0
for step in range(60):
    root = (root[0] + 0.01, root[1], root[2])
    pos = sim.step(1.0 / 60.0, root)
    for j, p in enumerate(pos):
        expected = (rest[j][0] + root[0] - rest[0][0], rest[j][1], rest[j][2])
        max_err = max(max_err, max(abs(p[k] - expected[k]) for k in range(3)))
check("root_translation_exact", max_err <= 1e-9,
      f"max joint error after 60 translated steps {max_err:.3e} (tol 1e-9)")

# --- 4. Rest stability under full anchoring ---------------------------
rest = [(0.0, 0.0, 2.0), (0.5, 0.0, 2.0), (1.0, 0.0, 2.0)]
sim = ChainSim(rest, ChainParams(gravity_scale=1.0, damping=0.5,
                                 anchor_strength=1.0, stiffness_iterations=50))
max_err = 0.0
for _ in range(120):
    pos = sim.step(1.0 / 60.0, rest[0])
    for j, p in enumerate(pos):
        max_err = max(max_err, max(abs(p[k] - rest[j][k]) for k in range(3)))
check("rest_stability", max_err <= 1e-12,
      f"max deviation from rest over 120 steps {max_err:.3e} (tol 1e-12)")

print("RESULT:", "ALL PASS" if not FAILURES else f"FAILURES: {FAILURES}")
sys.exit(1 if FAILURES else 0)
