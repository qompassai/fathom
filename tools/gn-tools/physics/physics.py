"""GN bone-chain solver — clean-room reproduction, stage 1.

Pure Python, stdlib only, no Blender dependency. Implements the
bone-chain secondary-dynamics solver specified in SPEC-RECOVERED.md
section 2 (the recovered mechanism spec for GN Tools 2.8.23, hatch
~/workspace/third-party-tool-cleanroom-20261219/gn-tools/). The
reproduction is written from that spec; the original add-on was never
executed, installed, or transliterated (ruling D3).

Mechanisms implemented (spec section anchors):

- Goal shape from a root transform (pos + R * (S . rest_rel)), or from
  a Bone Restore goal transform bound at a neutral transform (2.4, 2.7).
- Semi-implicit integration with implicit spring stabilisation:
  v += a*h, then v *= exp(-drag*h) / (1 + k_pos*h^2) (2.4 step 3).
- Legacy positional shape spring, k_pos = 1600*(1-softness)^3
  * stiffness / mass (2.4 step 2).
- Local Bend: rotation-invariant XPBD turning-angle constraints with
  compliance from the shape stiffness, angular damping relative to the
  previous frame's angle, per-pass movement clamp, 3-colour joint
  sweeps, per-joint multipliers reset each substep (2.4c).
- Local Bend Pose Attraction spring, k_pos = 1600*pose_attraction^3
  / mass; Bone Restore replaces both springs with
  k_pos = 1600*goal_strength^3 / mass (2.4 step 2, 2.7).
- Shape damping as its own channel: rest-relative implicit damping at
  rate c = 2*zeta*sqrt(k_pos) against the goal velocity, so a rigidly
  moving goal produces no damping force (2.4 step 4). Drag (velocity
  retention) and contact friction (exp(-60*friction*h) tangential)
  are separate channels again (2.2, 2.6); nothing is conflated.
- Distance constraints in even/odd parity pair sweeps (2.4 step 6a):
  fixed-length positional projection when stretch == 0, XPBD elastic
  lengths with per-edge multipliers when stretch > 0, compliance
  alpha = 0.01 * rest_length * stretch^2 (2.2, 2.4b).
- Self-collision: symmetric projection between non-adjacent particles
  sampled from an immutable snapshot, target separation
  2 * self_radius, deterministic +/-X fallback for coincident pairs,
  pair distances cycled across passes (2.6).
- Mesh collision against caller-supplied triangle soups: nearest
  point + outward face normal, normal-only projection, on every
  constraint pass (2.6); contact velocity model after reconstruction
  (depenetration never becomes an outward kick; tangential friction
  retention) (2.6).
- Wind / point forces with gust modulation (2.2, 2.4 step 2).
- Safety guard: invalid-particle and root-teleport detection in the
  NOT(distance < bound) form (rejects NaN/Inf), whole-chain reset to
  the current goal shape with zero velocity, and the independent
  speed clamp (2.8).
- Velocity reconstruction v = (pos - old)/h with the root forced
  to zero (2.4 step 7).

Determinism: a pure function of (rest positions, parameters, the
sequence of step() inputs). All iteration is in fixed index order;
ties in nearest-triangle search resolve to the first triangle. No
randomness, no wall clock, no dict-order dependence.

Conventions: positions are (x, y, z) float tuples, Z-up, metres,
seconds. Particle 0 is the root: inverse mass 0, pinned to the root
position every substep.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

Vec = tuple[float, float, float]
Mat = tuple[Vec, Vec, Vec]  # 3 rows of a rotation matrix

ZERO: Vec = (0.0, 0.0, 0.0)
IDENTITY: Mat = ((1.0, 0.0, 0.0), (0.0, 1.0, 0.0), (0.0, 0.0, 1.0))

MAX_PARTICLES = 257  # spec 2.1 hard limit per chain


class ChainError(ValueError):
    """Named refusal. The message is a stable machine-readable name."""


# ---------------------------------------------------------------- vectors

def _add(a: Vec, b: Vec) -> Vec:
    return (a[0] + b[0], a[1] + b[1], a[2] + b[2])


def _sub(a: Vec, b: Vec) -> Vec:
    return (a[0] - b[0], a[1] - b[1], a[2] - b[2])


def _scale(a: Vec, s: float) -> Vec:
    return (a[0] * s, a[1] * s, a[2] * s)


def _dot(a: Vec, b: Vec) -> float:
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def _cross(a: Vec, b: Vec) -> Vec:
    return (a[1] * b[2] - a[2] * b[1],
            a[2] * b[0] - a[0] * b[2],
            a[0] * b[1] - a[1] * b[0])


def _length(a: Vec) -> float:
    return math.sqrt(_dot(a, a))


def _finite(v: float) -> bool:
    return math.isfinite(v)


def _vec_finite(a: Vec) -> bool:
    return _finite(a[0]) and _finite(a[1]) and _finite(a[2])


def _perp_fallback(u: Vec) -> Vec:
    """Deterministic unit vector perpendicular to unit vector u:
    cross with the coordinate axis least aligned with u (ties break
    to the lowest axis index). Spec 2.4c collinear-singularity rule."""
    axes = ((1.0, 0.0, 0.0), (0.0, 1.0, 0.0), (0.0, 0.0, 1.0))
    best = 0
    best_abs = abs(u[0])
    for k in (1, 2):
        if abs(u[k]) < best_abs:
            best = k
            best_abs = abs(u[k])
    n = _cross(u, axes[best])
    ln = _length(n)
    return _scale(n, 1.0 / ln)


# ---------------------------------------------------------------- matrices

def mat_vec(m: Mat, v: Vec) -> Vec:
    return (_dot(m[0], v), _dot(m[1], v), _dot(m[2], v))


def mat_transpose_vec(m: Mat, v: Vec) -> Vec:
    return (m[0][0] * v[0] + m[1][0] * v[1] + m[2][0] * v[2],
            m[0][1] * v[0] + m[1][1] * v[1] + m[2][1] * v[2],
            m[0][2] * v[0] + m[1][2] * v[1] + m[2][2] * v[2])


def rotation_axis_angle(axis: Vec, angle: float) -> Mat:
    """Rodrigues rotation matrix for a unit axis and angle (radians)."""
    x, y, z = axis
    c = math.cos(angle)
    s = math.sin(angle)
    t = 1.0 - c
    return ((t * x * x + c, t * x * y - s * z, t * x * z + s * y),
            (t * x * y + s * z, t * y * y + c, t * y * z - s * x),
            (t * x * z - s * y, t * y * z + s * x, t * z * z + c))


# ---------------------------------------------------------------- transform

@dataclass(frozen=True)
class Transform:
    """Affine placement: apply(p) = pos + R . (scale . p), R a pure
    rotation. Mirrors the goal-shape construction of spec 2.4."""

    pos: Vec = ZERO
    rot: Mat = IDENTITY
    scale: Vec = (1.0, 1.0, 1.0)

    def validate(self) -> None:
        if not _vec_finite(self.pos) or not _vec_finite(self.scale):
            raise ChainError("non_finite_input")
        for row in self.rot:
            if not _vec_finite(row):
                raise ChainError("non_finite_input")
        if self.scale[0] == 0.0 or self.scale[1] == 0.0 or self.scale[2] == 0.0:
            raise ChainError("invalid_parameter:scale")

    def apply(self, p: Vec) -> Vec:
        q = (self.scale[0] * p[0], self.scale[1] * p[1], self.scale[2] * p[2])
        return _add(self.pos, mat_vec(self.rot, q))

    def apply_direction(self, p: Vec) -> Vec:
        """Rotation * scale applied to a relative offset (no translation)."""
        q = (self.scale[0] * p[0], self.scale[1] * p[1], self.scale[2] * p[2])
        return mat_vec(self.rot, q)

    def inverse_apply(self, p: Vec) -> Vec:
        q = mat_transpose_vec(self.rot, _sub(p, self.pos))
        return (q[0] / self.scale[0], q[1] / self.scale[1], q[2] / self.scale[2])


# ---------------------------------------------------------------- parameters

@dataclass(frozen=True)
class ChainParams:
    """Chain parameters, spec 2.2. Defaults are the property defaults;
    a fresh chain's effective values normally come from a preset (2.3).
    shape_mode default here is LOCAL, the mode new chains get (2.5)."""

    substeps: int = 1            # 1..64, h = dt / substeps
    iterations: int = 12         # solver passes per substep, 2..256
    gravity: Vec = (0.0, 0.0, -9.81)
    drag: float = 3.0            # 1/s; retention exp(-drag*h)
    shape_mode: str = "LOCAL"    # "LEGACY" | "LOCAL"
    softness: float = 0.7        # 0..1; shape k ~ (1-softness)^3
    stiffness: float = 1.0       # 0..20; shape stiffness multiplier
    mass: float = 1.0            # total chain mass, shared by free particles
    stretch: float = 0.0         # 0..1; 0 = fixed-length fast path
    damping: float = 0.0         # zeta, shape damping ratio 0..2
    pose_attraction: float = 0.0  # LOCAL only, 0..1
    goal_enabled: bool = False   # Bone Restore
    goal_strength: float = 0.7   # 0..1
    radius: float = 0.01         # mesh collision margin
    friction: float = 0.05       # contact tangential friction 0..1
    mesh_collision: bool = True
    self_collision: bool = False
    self_radius: float = 0.04
    skip_neighbors: int = 2      # index distance excluded from self-collision
    safety_enabled: bool = True
    safety_distance: float = 2.0  # x total rest chain length
    safety_speed: float = 20.0    # chain-lengths / s
    safety_teleport: float = 1.0  # root jump x chain length forcing recovery
    forces_enabled: bool = False
    force_mode: str = "WIND"      # "WIND" | "POINT"
    force_strength: float = 5.0   # total chain force, N
    force_range: float = 5.0      # point-force quadratic falloff distance
    force_gust: float = 0.0       # 0..1
    force_frequency: float = 1.0  # Hz

    def validate(self) -> None:
        def bad(name: str) -> ChainError:
            return ChainError(f"invalid_parameter:{name}")

        if not (1 <= self.substeps <= 64):
            raise bad("substeps")
        if not (1 <= self.iterations <= 256):
            raise bad("iterations")
        if not _vec_finite(self.gravity):
            raise ChainError("non_finite_input")
        if not _finite(self.drag) or self.drag < 0.0:
            raise bad("drag")
        if self.shape_mode not in ("LEGACY", "LOCAL"):
            raise bad("shape_mode")
        if not _finite(self.softness) or not 0.0 <= self.softness <= 1.0:
            raise bad("softness")
        if not _finite(self.stiffness) or not 0.0 <= self.stiffness <= 20.0:
            raise bad("stiffness")
        if not _finite(self.mass) or self.mass <= 0.0:
            raise bad("mass")
        if not _finite(self.stretch) or not 0.0 <= self.stretch <= 1.0:
            raise bad("stretch")
        if not _finite(self.damping) or not 0.0 <= self.damping <= 2.0:
            raise bad("damping")
        if not _finite(self.pose_attraction) or not 0.0 <= self.pose_attraction <= 1.0:
            raise bad("pose_attraction")
        if not _finite(self.goal_strength) or not 0.0 <= self.goal_strength <= 1.0:
            raise bad("goal_strength")
        if not _finite(self.radius) or self.radius <= 0.0:
            raise bad("radius")
        if not _finite(self.friction) or not 0.0 <= self.friction <= 1.0:
            raise bad("friction")
        if not _finite(self.self_radius) or self.self_radius <= 0.0:
            raise bad("self_radius")
        if not (0 <= self.skip_neighbors <= 32):
            raise bad("skip_neighbors")
        if not _finite(self.safety_distance) or self.safety_distance <= 0.0:
            raise bad("safety_distance")
        if not _finite(self.safety_speed) or self.safety_speed <= 0.0:
            raise bad("safety_speed")
        if not _finite(self.safety_teleport) or self.safety_teleport <= 0.0:
            raise bad("safety_teleport")
        if self.force_mode not in ("WIND", "POINT"):
            raise bad("force_mode")
        if not _finite(self.force_strength):
            raise bad("force_strength")
        if not _finite(self.force_range) or self.force_range <= 0.0:
            raise bad("force_range")
        if not _finite(self.force_gust) or not 0.0 <= self.force_gust <= 1.0:
            raise bad("force_gust")
        if not _finite(self.force_frequency) or self.force_frequency <= 0.0:
            raise bad("force_frequency")


# ---------------------------------------------------------------- presets
# Spec 2.3, transcribed as data. Motion preset fields:
# (softness, drag, friction, mass, stiffness, stretch, damping
#  [, pose_attraction for Local Bend]). Presets only write their listed
# parameters. The LEGACY "Body Jiggle" preset additionally writes
# gravity = 0 (noted inline).

@dataclass(frozen=True)
class MotionPreset:
    softness: float
    drag: float
    friction: float
    mass: float
    stiffness: float
    stretch: float
    damping: float
    pose_attraction: float | None = None  # Local Bend table only
    gravity: Vec | None = None            # written only where the spec notes it


LEGACY_MOTION_PRESETS: dict[str, MotionPreset] = {
    "General": MotionPreset(0.7, 0.5, 0.05, 1.0, 1.0, 0.0, 0.0),
    "Hair": MotionPreset(0.82, 1.8, 0.15, 0.08, 0.12, 0.025, 0.25),
    "Cloth-like Strip": MotionPreset(0.94, 2.0, 0.35, 0.35, 0.4, 0.08, 0.25),
    "Body Jiggle": MotionPreset(0.35, 0.6, 0.05, 1.5, 1.8, 0.15, 0.55,
                                gravity=(0.0, 0.0, 0.0)),
    "Loose Chain": MotionPreset(1.0, 0.35, 0.1, 2.0, 1.0, 0.0, 0.0),
    "Elastic / Rubber": MotionPreset(0.65, 0.8, 0.25, 0.6, 0.4, 0.7, 0.3),
    "Stiff Antenna": MotionPreset(0.35, 0.4, 0.05, 0.25, 1.5, 0.0, 0.2),
}

LOCAL_MOTION_PRESETS: dict[str, MotionPreset] = {
    "General": MotionPreset(0.63, 0.5, 0.05, 1.0, 1.0, 0.0, 0.0, 0.0),
    "Hair": MotionPreset(0.78, 1.8, 0.15, 0.08, 0.12, 0.025, 0.3, 0.0),
    "Cloth-like Strip": MotionPreset(0.9, 2.0, 0.35, 0.35, 0.4, 0.08, 0.3, 0.0),
    "Body Jiggle": MotionPreset(0.35, 0.6, 0.05, 1.5, 1.8, 0.15, 0.55, 0.45),
    "Loose Chain": MotionPreset(1.0, 0.2, 0.1, 2.0, 0.0, 0.0, 0.0, 0.0),
    "Elastic / Rubber": MotionPreset(0.6, 0.8, 0.25, 0.6, 0.4, 0.7, 0.3, 0.0),
    "Stiff Antenna": MotionPreset(0.3, 0.4, 0.05, 0.25, 1.5, 0.0, 0.25, 0.55),
}

# The spec's first row is "General / Tail": one tuning under two names
# (chains are initialised from the Local Bend GENERAL preset, 2.1/2.3).
PRESET_ALIASES: dict[str, str] = {"Tail": "General"}

# Quality presets: (substeps, iterations). Spec 2.3.
QUALITY_PRESETS: dict[str, tuple[int, int]] = {
    "Flash": (1, 12),
    "Low": (2, 16),
    "Medium": (4, 24),
    "High": (6, 32),
    "Extreme": (8, 48),
}


def motion_preset(shape_mode: str, name: str) -> MotionPreset:
    """Look up a motion preset by mode and name (aliases resolved)."""
    table = LEGACY_MOTION_PRESETS if shape_mode == "LEGACY" else LOCAL_MOTION_PRESETS
    key = PRESET_ALIASES.get(name, name)
    try:
        return table[key]
    except KeyError:
        raise ChainError(f"unknown_preset:{name}") from None


def apply_motion_preset(params: ChainParams, name: str) -> ChainParams:
    """Return params with the named preset's listed fields written
    (spec 2.3: presets only write their listed parameters)."""
    from dataclasses import replace

    p = motion_preset(params.shape_mode, name)
    changes: dict = {
        "softness": p.softness, "drag": p.drag, "friction": p.friction,
        "mass": p.mass, "stiffness": p.stiffness, "stretch": p.stretch,
        "damping": p.damping,
    }
    if p.pose_attraction is not None:
        changes["pose_attraction"] = p.pose_attraction
    if p.gravity is not None:
        changes["gravity"] = p.gravity
    return replace(params, **changes)


def apply_quality_preset(params: ChainParams, name: str) -> ChainParams:
    from dataclasses import replace

    try:
        substeps, iterations = QUALITY_PRESETS[name]
    except KeyError:
        raise ChainError(f"unknown_preset:{name}") from None
    return replace(params, substeps=substeps, iterations=iterations)


# ---------------------------------------------------------------- bend geometry

def turning_angle(a: Vec, b: Vec) -> tuple[float, Vec, float, float]:
    """Turning angle at a joint from segment vectors a (in) and b (out).

    Returns (theta, bend_normal, len_a, len_b) with
    theta = atan2(|u x w|, u . w) over the normalised directions
    (spec 2.4c). At the collinear singularity the normal is the
    deterministic perpendicular fallback. A zero-length segment yields
    theta 0 and zero lengths; callers must skip such joints.
    """
    la = _length(a)
    lb = _length(b)
    if la == 0.0 or lb == 0.0:
        return 0.0, (0.0, 0.0, 1.0), la, lb
    u = _scale(a, 1.0 / la)
    w = _scale(b, 1.0 / lb)
    cr = _cross(u, w)
    s = _length(cr)
    if s < 1e-12:
        n = _perp_fallback(u)
    else:
        n = _scale(cr, 1.0 / s)
    return math.atan2(s, _dot(u, w)), n, la, lb


def bend_gradient(a: Vec, b: Vec) -> tuple[Vec, Vec, Vec] | None:
    """Gradients of the turning angle wrt (p_prev, p_mid, p_next),
    where a = p_mid - p_prev and b = p_next - p_mid.

    With n the bend normal, u/w the normalised segment directions:
      d theta/d p_prev =  (n x u) / |a|
      d theta/d p_next =  (n x w) / |b|
      d theta/d p_mid  = -(n x u)/|a| - (n x w)/|b|
    Returns None for a zero-length segment (undefined gradient).
    """
    theta, n, la, lb = turning_angle(a, b)
    del theta
    if la == 0.0 or lb == 0.0:
        return None
    u = _scale(a, 1.0 / la)
    w = _scale(b, 1.0 / lb)
    g_prev = _scale(_cross(n, u), 1.0 / la)
    g_next = _scale(_cross(n, w), 1.0 / lb)
    g_mid = _scale(_add(g_prev, g_next), -1.0)
    return g_prev, g_mid, g_next


# ---------------------------------------------------------------- mesh geometry

def closest_point_triangle(p: Vec, a: Vec, b: Vec, c: Vec) -> Vec:
    """Closest point on triangle abc to p (Ericson's region tests)."""
    ab = _sub(b, a)
    ac = _sub(c, a)
    ap = _sub(p, a)
    d1 = _dot(ab, ap)
    d2 = _dot(ac, ap)
    if d1 <= 0.0 and d2 <= 0.0:
        return a
    bp = _sub(p, b)
    d3 = _dot(ab, bp)
    d4 = _dot(ac, bp)
    if d3 >= 0.0 and d4 <= d3:
        return b
    vc = d1 * d4 - d3 * d2
    if vc <= 0.0 and d1 >= 0.0 and d3 <= 0.0:
        v = d1 / (d1 - d3)
        return _add(a, _scale(ab, v))
    cp = _sub(p, c)
    d5 = _dot(ab, cp)
    d6 = _dot(ac, cp)
    if d6 >= 0.0 and d5 <= d6:
        return c
    vb = d5 * d2 - d1 * d6
    if vb <= 0.0 and d2 >= 0.0 and d6 <= 0.0:
        w = d2 / (d2 - d6)
        return _add(a, _scale(ac, w))
    va = d3 * d6 - d5 * d4
    if va <= 0.0 and (d4 - d3) >= 0.0 and (d5 - d6) >= 0.0:
        w = (d4 - d3) / ((d4 - d3) + (d5 - d6))
        return _add(b, _scale(_sub(c, b), w))
    denom = 1.0 / (va + vb + vc)
    v = vb * denom
    w = vc * denom
    return _add(a, _add(_scale(ab, v), _scale(ac, w)))


def triangle_normal(a: Vec, b: Vec, c: Vec) -> Vec | None:
    """Outward face normal from winding; None for a degenerate face."""
    n = _cross(_sub(b, a), _sub(c, a))
    ln = _length(n)
    if ln == 0.0:
        return None
    return _scale(n, 1.0 / ln)


Triangle = tuple[Vec, Vec, Vec]


# ---------------------------------------------------------------- solver

class BoneChainSolver:
    """One captured bone chain (spec 2.1/2.4).

    rest_positions are the captured particle positions (absolute).
    With Bone Restore (params.goal_enabled), goal_neutral is the goal
    object's transform at bind time; the captured shape is stored in
    goal-local coordinates so the chain keeps its captured shape when
    the goal sits at its neutral transform (spec 2.7).
    """

    def __init__(
        self,
        rest_positions: list[Vec],
        params: ChainParams,
        goal_neutral: Transform | None = None,
        initial_velocities: list[Vec] | None = None,
    ):
        params.validate()
        n = len(rest_positions)
        if n < 2:
            raise ChainError("chain_too_short")
        if n > MAX_PARTICLES:
            raise ChainError("chain_too_long")
        rest: list[Vec] = []
        for p in rest_positions:
            q = (float(p[0]), float(p[1]), float(p[2]))
            if not _vec_finite(q):
                raise ChainError("non_finite_input")
            rest.append(q)
        self.rest = rest
        self.n = n
        self.params = params
        # Captured segment lengths and total chain length (spec 2.2/2.8).
        self.rest_lengths: list[float] = [
            _length(_sub(rest[i + 1], rest[i])) for i in range(n - 1)
        ]
        if any(ln <= 0.0 for ln in self.rest_lengths):
            raise ChainError("zero_length_chain")
        self.chain_length = sum(self.rest_lengths)
        self.rest_scale = self.chain_length / (n - 1)  # mean segment length
        # Rest positions relative to the root capture point (spec 2.1:
        # host positions are relative to the first point).
        self.rest_rel: list[Vec] = [_sub(p, rest[0]) for p in rest]
        # Rest turning angles per interior joint (rotation-invariant).
        self.rest_theta: list[float] = []
        for j in range(1, n - 1):
            theta, _, _, _ = turning_angle(
                _sub(rest[j], rest[j - 1]), _sub(rest[j + 1], rest[j]))
            self.rest_theta.append(theta)
        # Per-particle inverse mass: total mass shared equally by the
        # free particles; the root's inverse mass is 0 (spec 2.4).
        self.inv_mass: list[float] = [0.0] + [
            (n - 1) / params.mass for _ in range(n - 1)
        ]
        # Bone Restore binding (spec 2.7).
        self.rest_goal_local: list[Vec] | None = None
        if params.goal_enabled:
            if goal_neutral is None:
                raise ChainError("goal_neutral_required")
            goal_neutral.validate()
            self.rest_goal_local = [
                goal_neutral.inverse_apply(p) for p in rest
            ]
        # State.
        self.pos: list[Vec] = list(rest)
        if initial_velocities is None:
            self.vel: list[Vec] = [ZERO] * n
        else:
            if len(initial_velocities) != n:
                raise ChainError("invalid_parameter:initial_velocities")
            vel: list[Vec] = []
            for v in initial_velocities:
                q = (float(v[0]), float(v[1]), float(v[2]))
                if not _vec_finite(q):
                    raise ChainError("non_finite_input")
                vel.append(q)
            vel[0] = ZERO
            self.vel = vel
        self._prev_goal: list[Vec] | None = None
        self._theta_prev: list[float] = list(self.rest_theta)
        self._prev_root: Vec | None = None
        self._lambda_edge: list[float] = [0.0] * (n - 1)
        self._lambda_bend: list[float] = [0.0] * max(0, n - 2)
        self._pass_counter = 0
        self._hit: list[bool] = [False] * n
        self._hit_normal: list[Vec] = [ZERO] * n

    # ------------------------------------------------------------ shape maths

    def goal_shape(self, root: Transform,
                   goal: Transform | None = None) -> list[Vec]:
        """The animated rest shape for this frame (spec 2.4): the
        captured shape under the root transform, or under the Bone
        Restore goal transform when restore is enabled (spec 2.7)."""
        if self.params.goal_enabled:
            if goal is None:
                raise ChainError("goal_transform_required")
            assert self.rest_goal_local is not None
            return [goal.apply(p) for p in self.rest_goal_local]
        return [root.apply(p) for p in self.rest_rel]

    def spring_k(self) -> float:
        """Positional spring constant k_pos (spec 2.4 step 2). Bone
        Restore replaces both other springs; Local Bend's positional
        term exists only through Pose Attraction."""
        prm = self.params
        if prm.goal_enabled:
            return 1600.0 * prm.goal_strength ** 3 / prm.mass
        if prm.shape_mode == "LEGACY":
            return (1600.0 * (1.0 - prm.softness) ** 3
                    * prm.stiffness / prm.mass)
        return 1600.0 * prm.pose_attraction ** 3 / prm.mass

    def shape_k(self) -> float:
        """Shape stiffness behind Local Bend compliance (spec 2.2:
        softness sets k ~ (1-softness)^3, stiffness multiplies it;
        the same constant the Legacy mode spends on its positional
        spring). Softness 1 or stiffness 0 disables bend (spec 2.5)."""
        prm = self.params
        return (1600.0 * (1.0 - prm.softness) ** 3
                * prm.stiffness / prm.mass)

    def turning_angles(self) -> list[float]:
        """Current turning angle per interior joint."""
        out = []
        for j in range(1, self.n - 1):
            theta, _, _, _ = turning_angle(
                _sub(self.pos[j], self.pos[j - 1]),
                _sub(self.pos[j + 1], self.pos[j]))
            out.append(theta)
        return out

    # ------------------------------------------------------------ safety

    def _any_invalid(self, root_pos: Vec) -> bool:
        """Spec 2.8: a particle is invalid when NOT(distance < bound);
        the negated form also rejects NaN/Inf positions."""
        bound = self.params.safety_distance * self.chain_length
        for p in self.pos:
            if not (_length(_sub(p, root_pos)) < bound):
                return True
        return False

    def _reset_to_goal(self, goal: list[Vec]) -> None:
        self.pos = list(goal)
        self.vel = [ZERO] * self.n
        self._prev_goal = list(goal)
        self._theta_prev = []
        for j in range(1, self.n - 1):
            theta, _, _, _ = turning_angle(
                _sub(goal[j], goal[j - 1]), _sub(goal[j + 1], goal[j]))
            self._theta_prev.append(theta)
        self._lambda_edge = [0.0] * (self.n - 1)
        self._lambda_bend = [0.0] * max(0, self.n - 2)

    # ------------------------------------------------------------ constraints

    def _distance_pass(self, parity: int, target_lengths: list[float],
                       h: float) -> None:
        """One parity colour of distance constraints (spec 2.4 step 6a/b).
        Pairs in a colour are disjoint, so in-place Gauss-Seidel within
        the colour equals a snapshot sweep."""
        prm = self.params
        pos = self.pos
        w = self.inv_mass
        if prm.stretch > 0.0:
            # XPBD elastic lengths; per-edge lambda owned by the
            # higher-index endpoint, accumulated across this substep's
            # passes (spec 2.4b).
            for e in range(parity, self.n - 1, 2):
                i, j = e, e + 1
                delta = _sub(pos[j], pos[i])
                dist = _length(delta)
                if dist == 0.0:
                    continue
                c = dist - target_lengths[e]
                alpha = (0.01 * self.rest_lengths[e] * prm.stretch ** 2) / (h * h)
                denom = w[i] + w[j] + alpha
                if denom == 0.0:
                    continue
                dlam = -(c + alpha * self._lambda_edge[e]) / denom
                self._lambda_edge[e] += dlam
                dirv = _scale(delta, 1.0 / dist)
                pos[i] = _add(pos[i], _scale(dirv, -dlam * w[i]))
                pos[j] = _add(pos[j], _scale(dirv, dlam * w[j]))
        else:
            # Fixed-length positional projection (spec 2.4 step 6a):
            # inverse-mass weighted, so a root pair gives the free
            # particle the full correction and free/free pairs split.
            for e in range(parity, self.n - 1, 2):
                i, j = e, e + 1
                delta = _sub(pos[j], pos[i])
                dist = _length(delta)
                if dist == 0.0:
                    continue
                wsum = w[i] + w[j]
                if wsum == 0.0:
                    continue
                diff = (dist - target_lengths[e]) / dist
                pos[i] = _add(pos[i], _scale(delta, diff * (w[i] / wsum)))
                pos[j] = _sub(pos[j], _scale(delta, diff * (w[j] / wsum)))

    def _bend_pass(self, colour: int, h: float, k_shape: float) -> None:
        """One colour (j % 3) of Local Bend turning-angle XPBD
        (spec 2.4c). Triples in a colour are disjoint, so sequential
        application equals the spec's immutable-source sweep."""
        prm = self.params
        if self.n < 3 or k_shape <= 0.0:
            return
        pos = self.pos
        w = self.inv_mass
        zeta = prm.damping
        gamma = (2.0 * zeta / (math.sqrt(k_shape) * h)) if zeta > 0.0 else 0.0
        for j in range(1, self.n - 1):
            if j % 3 != colour:
                continue
            a = _sub(pos[j], pos[j - 1])
            b = _sub(pos[j + 1], pos[j])
            grads = bend_gradient(a, b)
            if grads is None:
                continue
            theta, _, la, lb = turning_angle(a, b)
            g_prev, g_mid, g_next = grads
            c = theta - self.rest_theta[j - 1]
            # Compliance from the shape stiffness; w is the middle
            # (owning) particle's inverse mass (spec 2.4c).
            alpha = w[j] / (k_shape * h * h * self.rest_scale ** 2)
            denom = (w[j - 1] * _dot(g_prev, g_prev)
                     + w[j] * _dot(g_mid, g_mid)
                     + w[j + 1] * _dot(g_next, g_next) + alpha)
            if denom == 0.0:
                continue
            damp_term = gamma * (theta - self._theta_prev[j - 1])
            dlam = -(c + damp_term
                     + alpha * self._lambda_bend[j - 1]) / denom
            # Clamp: no particle moves more than 1/4 of the shorter
            # adjacent segment in one pass (spec 2.4c).
            max_g = max(w[j - 1] * _length(g_prev),
                        w[j] * _length(g_mid),
                        w[j + 1] * _length(g_next))
            if max_g > 0.0:
                limit = 0.25 * min(la, lb) / max_g
                if dlam > limit:
                    dlam = limit
                elif dlam < -limit:
                    dlam = -limit
            self._lambda_bend[j - 1] += dlam
            pos[j - 1] = _add(pos[j - 1], _scale(g_prev, dlam * w[j - 1]))
            pos[j] = _add(pos[j], _scale(g_mid, dlam * w[j]))
            pos[j + 1] = _add(pos[j + 1], _scale(g_next, dlam * w[j + 1]))

    def _self_collision_pass(self) -> None:
        """Self-collision for one cycled pair distance (spec 2.6):
        corrections computed from an immutable snapshot and applied
        symmetrically, inverse-mass weighted."""
        prm = self.params
        n = self.n
        max_dist = n - 1
        span = max_dist - prm.skip_neighbors
        if span <= 0:
            return
        dist_idx = prm.skip_neighbors + 1 + (self._pass_counter % span)
        target = 2.0 * prm.self_radius
        w = self.inv_mass
        snap = list(self.pos)
        corrections: list[tuple[int, Vec]] = []
        for i in range(0, n - dist_idx):
            j = i + dist_idx
            wsum = w[i] + w[j]
            if wsum == 0.0:
                continue
            delta = _sub(snap[j], snap[i])
            dist = _length(delta)
            if dist >= target:
                continue
            if dist > 0.0:
                axis = _scale(delta, 1.0 / dist)
                push = target - dist
            else:
                # Coincident pair: deterministic +/-X by index order
                # (lower index toward -X, higher toward +X).
                axis = (1.0, 0.0, 0.0)
                push = target
            corrections.append((i, _scale(axis, -push * (w[i] / wsum))))
            corrections.append((j, _scale(axis, push * (w[j] / wsum))))
        for idx, corr in corrections:
            self.pos[idx] = _add(self.pos[idx], corr)

    def _mesh_collision_pass(self, colliders: list[Triangle]) -> None:
        """Mesh collision projection for every free particle
        (spec 2.6): nearest face point + outward normal, normal-only
        projection, hit state recorded for the velocity model."""
        prm = self.params
        radius = prm.radius
        for i in range(1, self.n):
            p = self.pos[i]
            best_q: Vec | None = None
            best_n: Vec | None = None
            best_d2 = math.inf
            for tri in colliders:
                nrm = triangle_normal(*tri)
                if nrm is None:
                    continue
                q = closest_point_triangle(p, *tri)
                d = _sub(p, q)
                d2 = _dot(d, d)
                if d2 < best_d2:
                    best_d2 = d2
                    best_q = q
                    best_n = nrm
            if best_q is None or best_n is None:
                continue
            vec = _sub(p, best_q)
            dist = _length(vec)
            signed = _dot(vec, best_n)
            if signed >= 0.0:
                # Outside: project along the offset direction.
                if dist >= radius:
                    continue
                if dist == 0.0:
                    new_p = _add(best_q, _scale(best_n, radius))
                else:
                    new_p = _add(best_q, _scale(vec, radius / dist))
            else:
                # Inside: project along the face normal.
                new_p = _add(p, _scale(best_n, radius - signed))
            self.pos[i] = new_p
            self._hit[i] = True
            self._hit_normal[i] = best_n

    # ------------------------------------------------------------ main step

    def step(
        self,
        dt_frame: float,
        root: Transform,
        goal: Transform | None = None,
        time: float = 0.0,
        colliders: list[Triangle] | tuple[Triangle, ...] = (),
        force_direction: Vec | None = None,
        force_point: Vec | None = None,
    ) -> list[Vec]:
        """Advance one frame. root is the root control's transform;
        goal is the Bone Restore goal object's transform (required
        iff params.goal_enabled). colliders are world-space triangle
        soups for mesh collision. force_direction is the wind control's
        local +Z in world space; force_point is the point-force
        control's world position. Returns the new positions."""
        prm = self.params
        if not _finite(dt_frame) or dt_frame <= 0.0:
            raise ChainError("invalid_dt")
        if not _finite(time):
            raise ChainError("non_finite_input")
        root.validate()
        if goal is not None:
            goal.validate()
        tris: list[Triangle] = []
        if prm.mesh_collision:
            for tri in colliders:
                t = tuple(
                    (float(v[0]), float(v[1]), float(v[2])) for v in tri
                )
                for v in t:
                    if not _vec_finite(v):  # type: ignore[arg-type]
                        raise ChainError("non_finite_input")
                tris.append(t)  # type: ignore[arg-type]

        goal_pos = self.goal_shape(root, goal)
        n = self.n
        # Goal-relative rest lengths for this frame: the captured
        # lengths as scaled by the driving transform (spec 2.4 step 6a).
        target_lengths = [
            _length(_sub(goal_pos[e + 1], goal_pos[e])) for e in range(n - 1)
        ]
        # Goal velocity, estimated once per frame (spec 2.4 step 4).
        if self._prev_goal is None:
            goal_vel = [ZERO] * n
        else:
            goal_vel = [
                _scale(_sub(goal_pos[i], self._prev_goal[i]), 1.0 / dt_frame)
                for i in range(n)
            ]
        k_pos = self.spring_k()
        k_shape = self.shape_k()
        bend_active = prm.shape_mode == "LOCAL" and k_shape > 0.0 and n >= 3

        # Force setup (spec 2.4 step 2): gust factor is frame-level.
        gust = 1.0 + prm.force_gust * math.sin(
            2.0 * math.pi * prm.force_frequency * time)
        force_accel_common = prm.force_strength * gust / prm.mass
        wind_dir: Vec | None = None
        if prm.forces_enabled and prm.force_mode == "WIND":
            if force_direction is None:
                raise ChainError("force_direction_required")
            ln = _length(force_direction)
            if ln == 0.0 or not _vec_finite(force_direction):
                raise ChainError("non_finite_input")
            wind_dir = _scale(force_direction, 1.0 / ln)
        point_pos: Vec | None = None
        if prm.forces_enabled and prm.force_mode == "POINT":
            if force_point is None:
                raise ChainError("force_point_required")
            if not _vec_finite(force_point):
                raise ChainError("non_finite_input")
            point_pos = (float(force_point[0]), float(force_point[1]),
                         float(force_point[2]))

        h = dt_frame / prm.substeps
        if h < 1e-6:
            h = 1e-6  # spec 2.4: h >= 1e-6
        retention = math.exp(-prm.drag * h)

        for _ in range(prm.substeps):
            # -- 1. Safety guard + teleport check; store root, old.
            if prm.safety_enabled:
                teleport = (
                    self._prev_root is not None
                    and _length(_sub(root.pos, self._prev_root))
                    > prm.safety_teleport * self.chain_length
                )
                if teleport or self._any_invalid(root.pos):
                    self._reset_to_goal(goal_pos)
            self._prev_root = root.pos
            old = list(self.pos)

            # -- 2. Accelerations: gravity + shape spring + forces.
            # -- 3. Semi-implicit integration, implicit stabilisation.
            stab = 1.0 + k_pos * h * h
            vel_factor = retention / stab
            for i in range(1, n):
                a = prm.gravity
                if k_pos > 0.0:
                    a = _add(a, _scale(_sub(goal_pos[i], self.pos[i]), k_pos))
                if wind_dir is not None:
                    a = _add(a, _scale(wind_dir, force_accel_common))
                elif point_pos is not None:
                    d = _sub(point_pos, self.pos[i])
                    dist = _length(d)
                    if dist > 0.0:
                        falloff = max(0.0, 1.0 - dist / prm.force_range)
                        a = _add(a, _scale(
                            d, force_accel_common * falloff * falloff / dist))
                v = _add(self.vel[i], _scale(a, h))
                v = _scale(v, vel_factor)
                self.vel[i] = v

            # -- 4. Shape damping (own channel, goal-relative).
            if prm.damping > 0.0 and k_pos > 0.0:
                c_rate = 2.0 * prm.damping * math.sqrt(k_pos)
                s = h * c_rate
                denom = 1.0 + k_pos * h * h + s
                for i in range(1, n):
                    v = self.vel[i]
                    self.vel[i] = _scale(
                        _add(_scale(v, 1.0 + k_pos * h * h),
                             _scale(goal_vel[i], retention * s)),
                        1.0 / denom)

            v_pre = list(self.vel)

            # -- 5. Speed clamp; integrate; pin the root.
            if prm.safety_enabled:
                max_speed = prm.safety_speed * self.chain_length
                for i in range(1, n):
                    sp = _length(self.vel[i])
                    if sp > max_speed:
                        self.vel[i] = _scale(self.vel[i], max_speed / sp)
            for i in range(1, n):
                self.pos[i] = _add(self.pos[i], _scale(self.vel[i], h))
            self.pos[0] = root.pos
            self.vel[0] = ZERO

            # -- 6. Constraint passes.
            passes = prm.iterations
            if prm.self_collision:
                passes = max(passes, math.ceil((n - 1) / 2))
            if bend_active:
                passes = math.ceil(passes / 6) * 6
            self._lambda_edge = [0.0] * (n - 1)
            self._lambda_bend = [0.0] * max(0, n - 2)
            self._hit = [False] * n
            self._hit_normal = [ZERO] * n
            for p in range(passes):
                self._distance_pass(p % 2, target_lengths, h)
                if bend_active:
                    self._bend_pass(p % 3, h, k_shape)
                if prm.self_collision:
                    self._self_collision_pass()
                self._pass_counter += 1
                if tris:
                    self._mesh_collision_pass(tris)
            self.pos[0] = root.pos

            # -- 7. Velocity reconstruction + contact velocity model.
            for i in range(1, n):
                self.vel[i] = _scale(_sub(self.pos[i], old[i]), 1.0 / h)
            self.vel[0] = ZERO
            if any(self._hit):
                fric_ret = math.exp(-60.0 * prm.friction * h)
                for i in range(1, n):
                    if not self._hit[i]:
                        continue
                    nrm = self._hit_normal[i]
                    v = self.vel[i]
                    vn = _dot(v, nrm)
                    vin = _dot(v_pre[i], nrm)
                    new_vn = min(max(vn, 0.0), max(vin, 0.0))
                    v = _add(v, _scale(nrm, new_vn - vn))
                    vt = _sub(v, _scale(nrm, _dot(v, nrm)))
                    v = _add(_scale(nrm, _dot(v, nrm)), _scale(vt, fric_ret))
                    self.vel[i] = v

        # Frame end: safety guard once more; per-frame state updates
        # (spec 2.4 steps 4/7 and 2.8).
        if prm.safety_enabled and self._any_invalid(root.pos):
            self._reset_to_goal(goal_pos)
        self._prev_goal = list(goal_pos)
        self._theta_prev = self.turning_angles()
        return list(self.pos)
