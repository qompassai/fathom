"""Stage-1 gates for the GN bone-chain solver reproduction.

The oracle for every fixture is the mathematics of SPEC-RECOVERED.md
section 2 (analytic closed forms where they exist, spec bounds where
they do not) — never the original add-on, which was never run.
Run: python3 tests/test_physics.py [module_dir]
"""

import hashlib
import importlib.util
import math
import os
import struct
import sys

_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..")
_path = os.path.join(_dir, "physics.py")
_spec = importlib.util.spec_from_file_location("gn_physics", _path)
phys = importlib.util.module_from_spec(_spec)
sys.modules["gn_physics"] = phys
_spec.loader.exec_module(phys)
assert "bpy" not in sys.modules, "physics must not import bpy"

ChainError = phys.ChainError
ChainParams = phys.ChainParams
Solver = phys.BoneChainSolver
Transform = phys.Transform
Rz = lambda a: phys.rotation_axis_angle((0.0, 0.0, 1.0), a)  # noqa: E731

FAILURES = []


def check(name, ok, detail):
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")
    if not ok:
        FAILURES.append(name)


def expect_refusal(name, fn, needle):
    try:
        fn()
    except ChainError as e:
        check(name, needle in str(e), f"refused with ChainError({e})")
        return
    except Exception as e:  # noqa: BLE001
        check(name, False, f"wrong exception {type(e).__name__}: {e}")
        return
    check(name, False, "no refusal raised")


def seg_lengths(pos):
    return [phys._length(phys._sub(pos[i + 1], pos[i]))
            for i in range(len(pos) - 1)]


IDENT = Transform()

# --- 1. Pendulum period (Legacy, spring off) -------------------------
# Single segment L=1, 5 degrees from vertical, k_pos = 0 (softness 1).
# Analytic T = 2*pi*sqrt(L/g); crossings recur once per period.
L, g = 1.0, 9.81
th = math.radians(5.0)
rest_p = [(0.0, 0.0, 0.0), (math.sin(th) * L, 0.0, -math.cos(th) * L)]
sim = Solver(rest_p, ChainParams(shape_mode="LEGACY", softness=1.0,
                                 drag=0.0, damping=0.0, substeps=4,
                                 iterations=48))
dt = 1.0 / 240.0
crossings, prev_x, t = [], rest_p[1][0], 0.0
for step in range(1, 240 * 6):
    pos = sim.step(dt, IDENT)
    t = step * dt
    if prev_x > 0.0 and pos[1][0] <= 0.0:
        crossings.append(t)
    prev_x = pos[1][0]
    if len(crossings) >= 3:
        break
measured_T = crossings[1] - crossings[0]
analytic_T = 2.0 * math.pi * math.sqrt(L / g)
err = abs(measured_T - analytic_T) / analytic_T
check("pendulum_period", err <= 0.02,
      f"measured {measured_T:.4f}s vs analytic {analytic_T:.4f}s, "
      f"rel err {err:.4f} (tol 2%)")

# --- 2. Damped envelope (drag channel) -------------------------------
# Velocity retention exp(-drag*h) is viscous damping: the pendulum
# amplitude envelope decays as exp(-drag*t/2).
sim = Solver(rest_p, ChainParams(shape_mode="LEGACY", softness=1.0,
                                 drag=1.0, damping=0.0, substeps=4,
                                 iterations=48))
peaks, prev_x, prev_prev_x = [], rest_p[1][0], rest_p[1][0]
for step in range(1, 240 * 10):
    pos = sim.step(dt, IDENT)
    t = step * dt
    x = pos[1][0]
    if prev_prev_x < prev_x and prev_x >= x and prev_x > 0.001:
        peaks.append((t - dt, prev_x))
    prev_prev_x, prev_x = prev_x, x
    if len(peaks) >= 5:
        break
if len(peaks) >= 3:
    xs = [p[0] for p in peaks]
    ys = [math.log(p[1]) for p in peaks]
    nn = len(xs)
    mx, my = sum(xs) / nn, sum(ys) / nn
    slope = (sum((xs[i] - mx) * (ys[i] - my) for i in range(nn))
             / sum((v - mx) ** 2 for v in xs))
    expected = -1.0 / 2.0
    rel = abs(slope - expected) / abs(expected)
    check("damped_envelope", rel <= 0.25,
          f"envelope slope {slope:.4f}/s vs expected {expected:.4f}/s, "
          f"rel err {rel:.4f} (tol 25%), peaks={len(peaks)}")
else:
    check("damped_envelope", False, f"only {len(peaks)} peaks found")

# --- 3. Drag retention + implicit stabiliser, exact factors ----------
# Huge segment (chord error ~1e-10): reconstructed speed after one
# substep must equal v0 * exp(-drag*h) / (1 + k_pos*h^2).
big = [(0.0, 0.0, 0.0), (1000.0, 0.0, 0.0)]
h = 1.0 / 60.0
sim = Solver(big, ChainParams(shape_mode="LEGACY", softness=1.0,
                              gravity=(0.0, 0.0, 0.0), drag=3.0,
                              substeps=1, iterations=4),
             initial_velocities=[(0.0, 0.0, 0.0), (0.0, 3.0, 0.0)])
sim.step(h, IDENT)
got = phys._length(sim.vel[1])
want = 3.0 * math.exp(-3.0 * h)
check("drag_retention_exact", abs(got - want) / want <= 1e-3,
      f"|v| {got:.6f} vs v0*exp(-drag*h) {want:.6f} (tol 0.1%)")
sim = Solver(big, ChainParams(shape_mode="LEGACY", softness=0.0,
                              stiffness=1.0, mass=1.0,
                              gravity=(0.0, 0.0, 0.0), drag=3.0,
                              substeps=1, iterations=4),
             initial_velocities=[(0.0, 0.0, 0.0), (0.0, 3.0, 0.0)])
sim.step(h, IDENT)  # particle starts exactly on the goal: spring accel 0
got = phys._length(sim.vel[1])
want = 3.0 * math.exp(-3.0 * h) / (1.0 + 1600.0 * h * h)
check("stabiliser_factor_exact", abs(got - want) / want <= 1e-3,
      f"|v| {got:.6f} vs v0*exp(-drag*h)/(1+k*h^2) {want:.6f} (tol 0.1%)")

# --- 4. Implicit stabilisation at extreme stiffness ------------------
# k_pos = 1600 * 20 / 0.01 = 3.2e6 at 30 fps, one substep: without the
# (1 + k*h^2) denominator this explodes in a single step.
sim = Solver([(0.0, 0.0, 0.0), (1.0, 0.0, 0.0)],
             ChainParams(shape_mode="LEGACY", softness=0.0, stiffness=20.0,
                         mass=0.01, gravity=(0.0, 0.0, 0.0), drag=0.0,
                         substeps=1, iterations=12))
sim.pos[1] = (1.0, 0.5, 0.0)
goal = sim.goal_shape(IDENT)
max_dev, finite = 0.0, True
for _ in range(600):
    pos = sim.step(1.0 / 30.0, IDENT)
    for p in pos:
        if not all(math.isfinite(c) for c in p):
            finite = False
    max_dev = max(max_dev, phys._length(phys._sub(pos[1], goal[1])))
final_dev = phys._length(phys._sub(sim.pos[1], goal[1]))
check("stabilisation_bounded", finite and max_dev <= 0.75 and final_dev < 0.02,
      f"finite={finite}, max deviation {max_dev:.4f} (bound 0.75), "
      f"final {final_dev:.2e} (tol 0.02) over 600 frames at k=3.2e6, 30fps")

# --- 5. Local Bend rotation invariance (+ Legacy contrast) -----------
rest_b = [(0.0, 0.0, 0.0), (1.0, 0.0, 0.0), (1.5, math.sqrt(3.0) / 2.0, 0.0)]
theta_rest = math.pi / 3.0
sim = Solver(rest_b, ChainParams(shape_mode="LOCAL", softness=0.63,
                                 gravity=(0.0, 0.0, 0.0), drag=0.0,
                                 damping=0.0, pose_attraction=0.0,
                                 substeps=1, iterations=12))
max_dtheta, max_speed = 0.0, 0.0
for f in range(120):
    root = Transform(pos=(0.0, 0.0, 0.0), rot=Rz(0.03 * (f + 1)))
    pos = sim.step(1.0 / 60.0, root)
    max_dtheta = max(max_dtheta,
                     abs(sim.turning_angles()[0] - theta_rest))
    max_speed = max(max_speed, max(phys._length(v) for v in sim.vel))
check("local_bend_rotation_invariance",
      max_dtheta < 1e-9 and max_speed < 1e-12,
      f"max |theta - theta_rest| {max_dtheta:.3e} (tol 1e-9), max speed "
      f"{max_speed:.3e} (tol 1e-12) under a rotating root, no spring")
sim = Solver(rest_b, ChainParams(shape_mode="LEGACY", softness=0.7,
                                 gravity=(0.0, 0.0, 0.0), drag=0.0,
                                 damping=0.0, substeps=1, iterations=12))
max_disp = 0.0
for f in range(120):
    root = Transform(pos=(0.0, 0.0, 0.0), rot=Rz(0.03 * (f + 1)))
    pos = sim.step(1.0 / 60.0, root)
    max_disp = max(max_disp, max(
        phys._length(phys._sub(pos[i], rest_b[i])) for i in range(3)))
check("legacy_spring_contrast", max_disp > 0.05,
      f"Legacy positional spring displaces the chain {max_disp:.3f} "
      f"(> 0.05) under the same rotating root")

# --- 6. Local Bend restores a perturbed turning angle ----------------
sim = Solver(rest_b, ChainParams(shape_mode="LOCAL", softness=0.63,
                                 gravity=(0.0, 0.0, 0.0), drag=0.0,
                                 damping=0.3, pose_attraction=0.0,
                                 substeps=2, iterations=12))
seg = phys._sub(rest_b[2], rest_b[1])
c, s = math.cos(0.3), math.sin(0.3)
sim.pos[2] = phys._add(rest_b[1], (c * seg[0] - s * seg[1],
                                   s * seg[0] + c * seg[1], seg[2]))
perturbed = abs(sim.turning_angles()[0] - theta_rest)
for _ in range(240):
    sim.step(1.0 / 60.0, IDENT)
final = abs(sim.turning_angles()[0] - theta_rest)
check("local_bend_restores_angle", perturbed > 0.29 and final < 0.003,
      f"perturbation {perturbed:.4f} rad -> residual {final:.2e} rad "
      f"(tol 0.003) after 240 frames")

# --- 7. Bend gradient vs finite differences ---------------------------
worst = 0.0
for k in range(8):
    a = (math.cos(0.7 * k + 0.3) * (0.7 + 0.1 * k),
         math.sin(0.7 * k + 0.3) * (0.7 + 0.1 * k),
         0.25 * math.sin(1.1 * k))
    b = (math.cos(1.3 * k + 1.0) * (0.8 + 0.05 * k),
         math.sin(1.3 * k + 1.0) * (0.8 + 0.05 * k),
         0.3 * math.cos(0.9 * k))
    ua = phys._scale(a, 1.0 / phys._length(a))
    ub = phys._scale(b, 1.0 / phys._length(b))
    if phys._length(phys._cross(ua, ub)) < 0.05:
        continue
    grads = phys.bend_gradient(a, b)
    pts = [(0.0, 0.0, 0.0), a, phys._add(a, b)]
    eps = 1e-6
    for pi in range(3):
        for comp in range(3):
            def theta_of(pp):
                aa = phys._sub(pp[1], pp[0])
                bb = phys._sub(pp[2], pp[1])
                return phys.turning_angle(aa, bb)[0]
            plus = [list(p) for p in pts]
            minus = [list(p) for p in pts]
            plus[pi][comp] += eps
            minus[pi][comp] -= eps
            fd = (theta_of([tuple(p) for p in plus])
                  - theta_of([tuple(p) for p in minus])) / (2.0 * eps)
            worst = max(worst, abs(fd - grads[pi][comp]))
check("bend_gradient_finite_difference", worst < 1e-5,
      f"max |analytic - central FD| {worst:.3e} (tol 1e-5)")

# --- 8. XPBD stretch equilibrium --------------------------------------
# Hanging segment, stretch 0.5: alpha = 0.01 * L * stretch^2; static
# elongation = alpha * m_particle * g.
sim = Solver([(0.0, 0.0, 0.0), (0.0, 0.0, -1.0)],
             ChainParams(shape_mode="LEGACY", softness=1.0, stretch=0.5,
                         mass=2.0, drag=3.0, damping=0.0, substeps=4,
                         iterations=64))
for _ in range(600):
    pos = sim.step(1.0 / 60.0, IDENT)
alpha = 0.01 * 1.0 * 0.5 ** 2
want_len = 1.0 + alpha * 2.0 * 9.81
got_len = seg_lengths(pos)[0]
rel = abs(got_len - want_len) / (want_len - 1.0)
check("xpbd_stretch_equilibrium",
      rel <= 0.25 and phys._length(sim.vel[1]) < 0.01,
      f"settled length {got_len:.5f} vs 1 + alpha*m*g {want_len:.5f}, "
      f"rel err on elongation {rel:.4f} (tol 25%), |v| "
      f"{phys._length(sim.vel[1]):.2e}")

# --- 9. Fixed-length path: parity sweeps converge to exact ------------
# Parity Gauss-Seidel converges linearly in the pass count (measured:
# 64 passes -> 5e-5, 256 passes -> 2.3e-9), so the gate runs at the
# spec's maximum pass count (2.2: iterations <= 256).
rest_f = [(0.0, 0.0, 0.0), (0.4, 0.0, 0.0), (0.8, 0.1, 0.0),
          (1.2, 0.1, 0.0), (1.6, 0.0, 0.0), (2.0, 0.0, 0.0)]
sim = Solver(rest_f, ChainParams(shape_mode="LEGACY", softness=1.0,
                                 drag=0.5, substeps=2, iterations=256))
worst = 0.0
for _ in range(90):
    pos = sim.step(1.0 / 60.0, IDENT)
    for got, want in zip(seg_lengths(pos), sim.rest_lengths):
        worst = max(worst, abs(got - want))
check("fixed_length_exact", worst < 1e-6,
      f"max segment-length error {worst:.3e} (tol 1e-6) over 90 frames")

# --- 10. Bone Restore pulls toward the goal shape, root unmoved ------
rest_r = [(0.0, 0.0, 0.0), (0.0, 0.5, 0.0), (0.0, 1.0, 0.0)]
sim = Solver(rest_r, ChainParams(shape_mode="LEGACY", goal_enabled=True,
                                 goal_strength=0.7, mass=1.0, drag=1.0,
                                 damping=0.2, gravity=(0.0, 0.0, 0.0),
                                 substeps=2, iterations=48),
             goal_neutral=Transform())
goal_t = Transform(pos=(2.0, 0.0, 0.0))
goal_pts = sim.goal_shape(IDENT, goal_t)


def mean_free_dist(pos, targets):
    return sum(phys._length(phys._sub(pos[i], targets[i]))
               for i in (1, 2)) / 2.0


d0 = mean_free_dist(sim.pos, goal_pts)
for _ in range(240):
    pos = sim.step(1.0 / 60.0, IDENT, goal=goal_t)
d1 = mean_free_dist(pos, goal_pts)
d_root = mean_free_dist(pos, rest_r)
len_err = max(abs(got - want) for got, want
              in zip(seg_lengths(pos), sim.rest_lengths))
check("bone_restore_goal",
      d1 < 0.75 * d0 and d_root > 0.5 and pos[0] == (0.0, 0.0, 0.0)
      and len_err < 1e-6,
      f"mean distance to restore goal {d0:.3f} -> {d1:.3f} (gate: 25% "
      f"reduction; the goals sit 2 m away on a 1 m tethered chain, so "
      f"~1.40 is the constrained optimum), distance to the root-relative "
      f"goal {d_root:.3f} (> 0.5: the restore goal, not the root goal, "
      f"drives the chain), root exact, length err {len_err:.3e}")

# --- 11. Safety: root teleport resets to the goal shape ---------------
sim = Solver([(0.0, 0.0, 0.0), (0.5, 0.0, 0.0), (1.0, 0.0, 0.0)],
             ChainParams(shape_mode="LOCAL", gravity=(0.0, 0.0, 0.0),
                         drag=0.0, substeps=1, iterations=12))
for _ in range(5):
    sim.step(1.0 / 60.0, IDENT)
far = Transform(pos=(3.0, 0.0, 0.0))  # jump 3.0 > teleport 1 x L (=1)
pos = sim.step(1.0 / 60.0, far)
goal_far = sim.goal_shape(far)
err = max(phys._length(phys._sub(pos[i], goal_far[i])) for i in range(3))
vmax = max(phys._length(v) for v in sim.vel)
check("safety_teleport_reset", err < 1e-12 and vmax == 0.0,
      f"after teleport, max |pos - goal| {err:.3e} (tol 1e-12), "
      f"max speed {vmax} (must be 0)")

# --- 12. Safety: NaN position recovers to the goal shape --------------
sim = Solver([(0.0, 0.0, 0.0), (0.5, 0.0, 0.0), (1.0, 0.0, 0.0)],
             ChainParams(shape_mode="LEGACY", softness=0.7,
                         gravity=(0.0, 0.0, 0.0), drag=0.0,
                         substeps=1, iterations=12))
for _ in range(3):
    sim.step(1.0 / 60.0, IDENT)
sim.pos[1] = (float("nan"), 0.0, 0.0)
pos = sim.step(1.0 / 60.0, IDENT)
goal0 = sim.goal_shape(IDENT)
err = max(phys._length(phys._sub(pos[i], goal0[i])) for i in range(3))
finite = all(math.isfinite(c) for p in pos for c in p)
check("safety_nan_recovery", finite and err < 1e-12,
      f"NaN injection recovered: finite={finite}, max |pos - goal| "
      f"{err:.3e} (tol 1e-12)")

# --- 13. Safety: speed clamp -------------------------------------------
sim = Solver([(0.0, 0.0, 0.0), (1.0, 0.0, 0.0)],
             ChainParams(shape_mode="LEGACY", softness=1.0,
                         gravity=(0.0, 0.0, 0.0), drag=0.0,
                         safety_speed=2.0, substeps=1, iterations=8),
             initial_velocities=[(0.0, 0.0, 0.0), (0.0, 100.0, 0.0)])
sim.step(1.0 / 60.0, IDENT)
got = phys._length(sim.vel[1])
check("safety_speed_clamp", got <= 2.0 * 1.02,
      f"injected speed 100 -> reconstructed {got:.4f} "
      f"(bound safety_speed x L = 2, tol 2%)")

# --- 14. Shape damping is goal-relative (rigid translation) -----------
rest_t = [(0.0, 0.0, 0.0), (0.5, 0.0, 0.0), (1.0, 0.0, 0.0)]
u = (0.3, 0.0, 0.0)
dt = 1.0 / 60.0
sim = Solver(rest_t, ChainParams(shape_mode="LEGACY", softness=0.5,
                                 stiffness=1.0, mass=1.0, damping=1.0,
                                 drag=0.0, gravity=(0.0, 0.0, 0.0),
                                 substeps=1, iterations=12),
             initial_velocities=[(0.0, 0.0, 0.0), u, u])
sim.pos = [phys._add(p, phys._scale(u, dt)) for p in rest_t]
worst = 0.0
for f in range(1, 123):
    root = Transform(pos=phys._scale(u, (f + 1) * dt))
    pos = sim.step(dt, root)
    if f >= 3:
        goal_now = sim.goal_shape(root)
        worst = max(worst, max(
            phys._length(phys._sub(pos[i], goal_now[i])) for i in range(3)))
check("shape_damping_rigid_translation", worst < 1e-5,
      f"max |pos - goal| {worst:.3e} (tol 1e-5) over 120 frames of "
      f"rigid goal translation at zeta=1: the damping update is the "
      f"identity at v == goal velocity, so no lag develops; the same "
      f"formula with goal velocity wrongly zeroed would shrink v by "
      f"(1+k*h^2)/(1+k*h^2+s) = 0.69 per frame and lag ~5e-3")

# --- 15. Preset tables vs the spec's values (independent transcription)
# Transcribed from SPEC-RECOVERED.md 2.3 a second time, here, so a typo
# in either transcription fails the gate.
LEGACY_WANT = {
    "General": (0.7, 0.5, 0.05, 1, 1, 0, 0),
    "Hair": (0.82, 1.8, 0.15, 0.08, 0.12, 0.025, 0.25),
    "Cloth-like Strip": (0.94, 2, 0.35, 0.35, 0.4, 0.08, 0.25),
    "Body Jiggle": (0.35, 0.6, 0.05, 1.5, 1.8, 0.15, 0.55),
    "Loose Chain": (1, 0.35, 0.1, 2, 1, 0, 0),
    "Elastic / Rubber": (0.65, 0.8, 0.25, 0.6, 0.4, 0.7, 0.3),
    "Stiff Antenna": (0.35, 0.4, 0.05, 0.25, 1.5, 0, 0.2),
}
LOCAL_WANT = {
    "General": (0.63, 0.5, 0.05, 1, 1, 0, 0, 0),
    "Hair": (0.78, 1.8, 0.15, 0.08, 0.12, 0.025, 0.3, 0),
    "Cloth-like Strip": (0.9, 2, 0.35, 0.35, 0.4, 0.08, 0.3, 0),
    "Body Jiggle": (0.35, 0.6, 0.05, 1.5, 1.8, 0.15, 0.55, 0.45),
    "Loose Chain": (1, 0.2, 0.1, 2, 0, 0, 0, 0),
    "Elastic / Rubber": (0.6, 0.8, 0.25, 0.6, 0.4, 0.7, 0.3, 0),
    "Stiff Antenna": (0.3, 0.4, 0.05, 0.25, 1.5, 0, 0.25, 0.55),
}
QUALITY_WANT = {"Flash": (1, 12), "Low": (2, 16), "Medium": (4, 24),
                "High": (6, 32), "Extreme": (8, 48)}


def preset_row(p, with_pa):
    row = (p.softness, p.drag, p.friction, p.mass, p.stiffness,
           p.stretch, p.damping)
    return row + ((p.pose_attraction,) if with_pa else ())


mismatch = []
for name, want in LEGACY_WANT.items():
    if preset_row(phys.LEGACY_MOTION_PRESETS[name], False) != want:
        mismatch.append(f"LEGACY {name}")
for name, want in LOCAL_WANT.items():
    if preset_row(phys.LOCAL_MOTION_PRESETS[name], True) != want:
        mismatch.append(f"LOCAL {name}")
if phys.QUALITY_PRESETS != QUALITY_WANT:
    mismatch.append("QUALITY")
if phys.LEGACY_MOTION_PRESETS["Body Jiggle"].gravity != (0.0, 0.0, 0.0):
    mismatch.append("Body Jiggle gravity")
if phys.motion_preset("LOCAL", "Tail") is not phys.LOCAL_MOTION_PRESETS["General"]:
    mismatch.append("Tail alias")
applied = phys.apply_motion_preset(
    ChainParams(shape_mode="LOCAL"), "Hair")
if not (applied.softness == 0.78 and applied.mass == 0.08
        and applied.pose_attraction == 0.0):
    mismatch.append("apply_motion_preset")
check("preset_tables", not mismatch,
      f"7 motion x 2 modes + 5 quality verified against spec 2.3; "
      f"mismatches: {mismatch}")

# --- 16. Determinism: twin run, byte-identical trajectories ------------
def scenario_digest():
    rest = [(0.35 * i, 0.05 * math.sin(i * 1.3), 0.0) for i in range(9)]
    sim = Solver(rest, ChainParams(
        shape_mode="LOCAL", softness=0.63, stiffness=1.0, mass=1.2,
        damping=0.3, pose_attraction=0.2, stretch=0.3, drag=0.8,
        self_collision=True, self_radius=0.05, skip_neighbors=2,
        forces_enabled=True, force_mode="WIND", force_strength=5.0,
        force_gust=0.5, force_frequency=2.0,
        substeps=2, iterations=12))
    floor = [((-5.0, -5.0, -0.6), (5.0, -5.0, -0.6), (5.0, 5.0, -0.6)),
             ((-5.0, -5.0, -0.6), (5.0, 5.0, -0.6), (-5.0, 5.0, -0.6))]
    digests = []
    for f in range(240):
        t = f / 60.0
        root = Transform(
            pos=(0.2 * math.sin(t * 0.7), 0.1 * math.cos(t * 0.7), 0.0),
            rot=Rz(0.1 * math.sin(t * 0.5)))
        pos = sim.step(1.0 / 60.0, root, time=t, colliders=floor,
                       force_direction=(0.3, 0.0, 1.0))
        flat = [c for p in pos for c in p]
        digests.append(hashlib.sha256(
            struct.pack("<%dd" % len(flat), *flat)).hexdigest())
    return digests


d1 = scenario_digest()
d2 = scenario_digest()
check("determinism_twin_run", d1 == d2,
      f"240 frame digests identical across two fresh runs; "
      f"final {d1[-1][:16]}...")

# --- 17. Self-collision separates a folded chain ------------------------
rest_h = [(0.0, 0.0, 0.0), (0.1, 0.0, 0.0), (0.2, 0.0, 0.0),
          (0.2, 0.012, 0.0), (0.1, 0.012, 0.0), (0.0, 0.012, 0.0)]
sim = Solver(rest_h, ChainParams(shape_mode="LEGACY", softness=1.0,
                                 gravity=(0.0, 0.0, 0.0), drag=1.0,
                                 self_collision=True, self_radius=0.04,
                                 skip_neighbors=2, substeps=2,
                                 iterations=24))
for _ in range(300):
    pos = sim.step(1.0 / 60.0, IDENT)
pairs = [(0, 5), (1, 4)]
min_sep = min(phys._length(phys._sub(pos[j], pos[i])) for i, j in pairs)
len_err = max(abs(got - want) for got, want
              in zip(seg_lengths(pos), sim.rest_lengths)) / max(sim.rest_lengths)
check("self_collision_separation", min_sep >= 0.068 and len_err < 0.02,
      f"folded arms separate to {min_sep:.4f} (target 2*self_radius "
      f"= 0.08, gate 0.068), length err {len_err:.4f} (tol 2%)")

# --- 18. Mesh collision: chain rests on a floor, no penetration --------
floor = [((-5.0, -5.0, 0.0), (5.0, -5.0, 0.0), (5.0, 5.0, 0.0)),
         ((-5.0, -5.0, 0.0), (5.0, 5.0, 0.0), (-5.0, 5.0, 0.0))]
rest_m = [(0.0, 0.0, 0.55), (0.3, 0.0, 0.55), (0.6, 0.0, 0.55)]
sim = Solver(rest_m, ChainParams(shape_mode="LEGACY", softness=1.0,
                                 drag=2.0, radius=0.05, substeps=2,
                                 iterations=24))
root_m = Transform(pos=(0.0, 0.0, 0.55))
for _ in range(300):
    pos = sim.step(1.0 / 60.0, root_m, colliders=floor)
min_z = min(p[2] for p in pos[1:])
tip_z = pos[2][2]
vz = max(abs(v[2]) for v in sim.vel)
check("mesh_collision_floor",
      min_z >= 0.05 - 1e-3 and tip_z <= 0.05 + 0.03 and vz < 0.1,
      f"min free-particle z {min_z:.4f} (floor + radius = 0.05), tip z "
      f"{tip_z:.4f} resting on the floor, residual |vz| {vz:.3f}: "
      f"depenetration produced no outward kick")

# --- 19. Wind and point forces ------------------------------------------
base = ChainParams(shape_mode="LEGACY", softness=0.7, stiffness=1.0,
                   mass=1.0, gravity=(0.0, 0.0, 0.0), drag=1.0,
                   substeps=2, iterations=24)
rest_w = [(0.0, 0.0, 0.0), (0.4, 0.0, 0.0), (0.8, 0.0, 0.0)]
sim = Solver(rest_w, ChainParams(
    **{**base.__dict__, "forces_enabled": True, "force_mode": "WIND",
       "force_strength": 5.0, "force_gust": 0.0}))
for _ in range(600):
    pos = sim.step(1.0 / 60.0, IDENT, force_direction=(0.0, 0.0, 1.0))
wind_z = pos[2][2]
sim = Solver(rest_w, ChainParams(
    **{**base.__dict__, "forces_enabled": True, "force_mode": "POINT",
       "force_strength": 5.0, "force_range": 5.0}))
for _ in range(600):
    pos = sim.step(1.0 / 60.0, IDENT, force_point=(0.8, 0.0, 1.5))
point_z = pos[2][2]
check("wind_and_point_forces", wind_z > 0.05 and point_z > 0.03,
      f"wind along +Z deflects the tip to z {wind_z:.3f} (> 0.05) "
      f"against the shape spring; point force above the tip lifts it "
      f"to z {point_z:.3f} (> 0.03)")

# --- 20. Adversarial refusals, by name ----------------------------------
expect_refusal("refuse_zero_length_chain",
               lambda: Solver([(0.0, 0.0, 0.0), (0.0, 0.0, 0.0)],
                              ChainParams()),
               "zero_length_chain")
expect_refusal("refuse_zero_length_segment",
               lambda: Solver([(0.0, 0.0, 0.0), (1.0, 0.0, 0.0),
                               (1.0, 0.0, 0.0)], ChainParams()),
               "zero_length_chain")
expect_refusal("refuse_nan_rest",
               lambda: Solver([(0.0, 0.0, 0.0), (float("nan"), 0.0, 0.0)],
                              ChainParams()),
               "non_finite_input")
expect_refusal("refuse_inf_rest",
               lambda: Solver([(0.0, 0.0, 0.0), (float("inf"), 0.0, 0.0)],
                              ChainParams()),
               "non_finite_input")
expect_refusal("refuse_chain_too_long",
               lambda: Solver([(float(i), 0.0, 0.0) for i in range(258)],
                              ChainParams()),
               "chain_too_long")
expect_refusal("refuse_chain_too_short",
               lambda: Solver([(0.0, 0.0, 0.0)], ChainParams()),
               "chain_too_short")
expect_refusal("refuse_zero_mass",
               lambda: Solver([(0.0, 0.0, 0.0), (1.0, 0.0, 0.0)],
                              ChainParams(mass=0.0)),
               "invalid_parameter:mass")
expect_refusal("refuse_bad_mode",
               lambda: Solver([(0.0, 0.0, 0.0), (1.0, 0.0, 0.0)],
                              ChainParams(shape_mode="SIDEWAYS")),
               "invalid_parameter:shape_mode")
_ok_sim = Solver([(0.0, 0.0, 0.0), (1.0, 0.0, 0.0)], ChainParams())
expect_refusal("refuse_zero_dt", lambda: _ok_sim.step(0.0, IDENT),
               "invalid_dt")
expect_refusal("refuse_nan_dt",
               lambda: _ok_sim.step(float("nan"), IDENT), "invalid_dt")
expect_refusal("refuse_unknown_preset",
               lambda: phys.motion_preset("LEGACY", "Bogus"),
               "unknown_preset:Bogus")
expect_refusal("refuse_restore_without_neutral",
               lambda: Solver([(0.0, 0.0, 0.0), (1.0, 0.0, 0.0)],
                              ChainParams(goal_enabled=True)),
               "goal_neutral_required")

print("RESULT:", "ALL PASS" if not FAILURES else f"FAILURES: {FAILURES}")
sys.exit(1 if FAILURES else 0)
