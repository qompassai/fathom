"""Estate Bone Dynamics - simulation core.

Pure Python, bpy-independent. Implements SPEC.md step semantics:
verlet integration with velocity retention (damping), root carry with
immobile fraction, rest-pose anchoring, and root-to-tip distance
constraint iterations. Deterministic: a pure function of (rest
positions, parameters, root sequence, dt sequence).
"""

from __future__ import annotations

import math
from dataclasses import dataclass

Vec = tuple[float, float, float]

GRAVITY: Vec = (0.0, 0.0, -9.81)


def _add(a: Vec, b: Vec) -> Vec:
    return (a[0] + b[0], a[1] + b[1], a[2] + b[2])


def _sub(a: Vec, b: Vec) -> Vec:
    return (a[0] - b[0], a[1] - b[1], a[2] - b[2])


def _scale(a: Vec, s: float) -> Vec:
    return (a[0] * s, a[1] * s, a[2] * s)


def _length(a: Vec) -> float:
    return math.sqrt(a[0] * a[0] + a[1] * a[1] + a[2] * a[2])


@dataclass(frozen=True)
class ChainParams:
    gravity_scale: float = 1.0
    damping: float = 0.5  # 1/s velocity decay rate
    anchor_strength: float = 0.1  # 0..1 per iteration
    stiffness_iterations: int = 20
    immobile: float = 0.0  # 0..1

    def validate(self) -> None:
        if self.gravity_scale < 0.0:
            raise ValueError("gravity_scale must be >= 0")
        if self.damping < 0.0:
            raise ValueError("damping must be >= 0")
        if not 0.0 <= self.anchor_strength <= 1.0:
            raise ValueError("anchor_strength must be in [0, 1]")
        if self.stiffness_iterations < 1:
            raise ValueError("stiffness_iterations must be >= 1")
        if not 0.0 <= self.immobile <= 1.0:
            raise ValueError("immobile must be in [0, 1]")


class ChainSim:
    """Verlet bone-chain simulation over joints p[0..n]."""

    def __init__(self, rest_positions: list[Vec], params: ChainParams):
        params.validate()
        if len(rest_positions) < 2:
            raise ValueError("chain needs at least 2 joints (1 segment)")
        self.rest: list[Vec] = [tuple(map(float, p)) for p in rest_positions]  # type: ignore[assignment]
        self.rest_lengths: list[float] = []
        for i in range(len(self.rest) - 1):
            seg = _length(_sub(self.rest[i + 1], self.rest[i]))
            if seg <= 0.0:
                raise ValueError(f"rest segment {i} has zero length")
            self.rest_lengths.append(seg)
        self.params = params
        self.pos: list[Vec] = list(self.rest)
        self.prev: list[Vec] = list(self.rest)
        self._root_prev: Vec = self.rest[0]

    def reset(self, root: Vec | None = None) -> None:
        origin = self.rest[0] if root is None else root
        shift = _sub(origin, self.rest[0])
        self.pos = [_add(p, shift) for p in self.rest]
        self.prev = list(self.pos)
        self._root_prev = origin

    def step(self, dt: float, root: Vec) -> list[Vec]:
        if dt <= 0.0:
            raise ValueError("dt must be > 0")
        prm = self.params
        root = tuple(map(float, root))  # type: ignore[assignment]
        # 1. Root carry.
        delta = _sub(root, self._root_prev)
        carry = _scale(delta, 1.0 - prm.immobile)
        if carry != (0.0, 0.0, 0.0):
            self.pos = [_add(p, carry) for p in self.pos]
            self.prev = [_add(p, carry) for p in self.prev]
        self._root_prev = root
        # 2. Verlet integration (non-root joints).
        retention = math.exp(-prm.damping * dt)
        accel = _scale(GRAVITY, prm.gravity_scale * dt * dt)
        for i in range(1, len(self.pos)):
            vel = _scale(_sub(self.pos[i], self.prev[i]), retention)
            self.prev[i] = self.pos[i]
            self.pos[i] = _add(_add(self.pos[i], vel), accel)
        # 3. Pin root (carrying its velocity).
        self.pos[0] = root
        self.prev[0] = _sub(root, delta)
        # 4. Iterations: anchor (except final), then distance pass.
        shift = _sub(root, self.rest[0])
        targets = [_add(r, shift) for r in self.rest]
        for it in range(prm.stiffness_iterations):
            if it < prm.stiffness_iterations - 1 and prm.anchor_strength > 0.0:
                a = prm.anchor_strength
                for i in range(1, len(self.pos)):
                    self.pos[i] = _add(self.pos[i], _scale(_sub(targets[i], self.pos[i]), a))
            self.pos[0] = root
            for i in range(len(self.rest_lengths)):
                seg = _sub(self.pos[i + 1], self.pos[i])
                dist = _length(seg)
                if dist > 0.0:
                    direction = _scale(seg, 1.0 / dist)
                else:
                    rest_seg = _sub(self.rest[i + 1], self.rest[i])
                    direction = _scale(rest_seg, 1.0 / self.rest_lengths[i])
                self.pos[i + 1] = _add(self.pos[i], _scale(direction, self.rest_lengths[i]))
            self.pos[0] = root
        return list(self.pos)
