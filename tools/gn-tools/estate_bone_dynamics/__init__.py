"""Estate Bone Dynamics - Blender add-on (thin bpy layer over core.py).

Estate original, built to hatch SPEC.md in
~/workspace/third-party-tool-cleanroom-20261219/gn-tools/. Not a
reproduction of any third-party add-on.
"""

from __future__ import annotations

import fnmatch

import bpy
from mathutils import Matrix, Vector

from .core import ChainParams, ChainSim

bl_info = {
    "name": "Estate Bone Dynamics",
    "author": "Estate (clean-room build, 2026-12-19)",
    "version": (1, 0, 0),
    "blender": (4, 2, 0),
    "location": "Properties > Scene > Estate Bone Dynamics; Pose Mode > Pose menu",
    "description": "Spring/verlet bone-chain dynamics with bake-to-keyframes.",
    "category": "Animation",
}


def discover_chains(armature_obj, pattern: str, collection: str) -> list[list[str]]:
    """Return chains as lists of pose-bone names, per SPEC chain discovery."""
    arm = armature_obj.data
    members: set[str] = set()
    if pattern:
        for pb in armature_obj.pose.bones:
            if fnmatch.fnmatchcase(pb.name, pattern):
                members.add(pb.name)
    if collection:
        coll = arm.collections.get(collection)
        if coll is not None:
            for bone in coll.bones:
                if bone.name in armature_obj.pose.bones:
                    members.add(bone.name)
    claimed: set[str] = set()
    chains: list[list[str]] = []
    roots = sorted(
        name
        for name in members
        if armature_obj.pose.bones[name].parent is None
        or armature_obj.pose.bones[name].parent.name not in members
    )
    for root_name in roots:
        if root_name in claimed:
            continue
        chain = [root_name]
        claimed.add(root_name)
        current = armature_obj.pose.bones[root_name]
        while True:
            children = sorted(
                c.name for c in current.children if c.name in members and c.name not in claimed
            )
            if not children:
                break
            nxt = children[0]
            chain.append(nxt)
            claimed.add(nxt)
            current = armature_obj.pose.bones[nxt]
        chains.append(chain)
    return chains


def _aim_matrix(head: Vector, tail: Vector, rest_x: Vector) -> Matrix:
    """Matrix with origin head, Y axis aimed head->tail, roll from rest_x."""
    y = tail - head
    if y.length == 0.0:
        y = Vector((0.0, 1.0, 0.0))
    y.normalize()
    x = rest_x - y * rest_x.dot(y)
    if x.length < 1e-8:
        x = Vector((1.0, 0.0, 0.0)) - y * y.x
    x.normalize()
    z = x.cross(y)
    return Matrix(
        (
            (x.x, y.x, z.x, head.x),
            (x.y, y.y, z.y, head.y),
            (x.z, y.z, z.z, head.z),
            (0.0, 0.0, 0.0, 1.0),
        )
    )


class ESTATEBONE_OT_bake(bpy.types.Operator):
    bl_idname = "object.estate_bone_dynamics_bake"
    bl_label = "Bake Bone Dynamics"
    bl_options = {"REGISTER", "UNDO"}

    @classmethod
    def poll(cls, context):
        obj = context.active_object
        return obj is not None and obj.type == "ARMATURE"

    def execute(self, context):
        scene = context.scene
        props = scene.estate_bone_dynamics
        obj = context.active_object
        if obj is None or obj.type != "ARMATURE":
            self.report({"ERROR"}, "Active object is not an armature")
            return {"CANCELLED"}
        chains_names = discover_chains(obj, props.pattern, props.collection)
        if not chains_names:
            self.report({"ERROR"}, "Empty chain set (pattern/collection matched no bones)")
            return {"CANCELLED"}
        params = ChainParams(
            gravity_scale=props.gravity_scale,
            damping=props.damping,
            anchor_strength=props.anchor_strength,
            stiffness_iterations=props.stiffness_iterations,
            immobile=props.immobile,
        )
        try:
            params.validate()
        except ValueError as exc:
            self.report({"ERROR"}, str(exc))
            return {"CANCELLED"}
        if props.substeps < 1:
            self.report({"ERROR"}, "substeps must be >= 1")
            return {"CANCELLED"}

        # Rest positions + rest X axes from edit bones (armature space).
        sims: list[tuple[list, ChainSim, list[Vector]]] = []
        for names in chains_names:
            rest: list[tuple[float, float, float]] = []
            rest_x: list[Vector] = []
            for name in names:
                eb = obj.data.bones[name]
                rest.append(tuple(eb.head_local))
                rest_x.append(eb.matrix_local.to_3x3() @ Vector((1.0, 0.0, 0.0)))
            last = obj.data.bones[names[-1]]
            rest.append(tuple(last.tail_local))
            try:
                sim = ChainSim(rest, params)
            except ValueError as exc:
                self.report({"ERROR"}, str(exc))
                return {"CANCELLED"}
            sims.append((names, sim, rest_x))

        fps = scene.render.fps / scene.render.fps_base
        dt = (1.0 / fps) / props.substeps
        start, end = scene.frame_start, scene.frame_end

        # Initialise sims at the first frame's root pose.
        scene.frame_set(start)
        context.view_layer.update()
        for names, sim, _ in sims:
            sim.reset(root=tuple(obj.pose.bones[names[0]].head))

        for frame in range(start, end + 1):
            scene.frame_set(frame)
            context.view_layer.update()
            for names, sim, rest_x in sims:
                root = tuple(obj.pose.bones[names[0]].head)
                positions = None
                for _ in range(props.substeps):
                    positions = sim.step(dt, root)
                for i, name in enumerate(names):
                    pb = obj.pose.bones[name]
                    head = Vector(positions[i])
                    tail = Vector(positions[i + 1])
                    pb.rotation_mode = "QUATERNION"
                    pb.matrix = _aim_matrix(head, tail, rest_x[i])
                    context.view_layer.update()
                    pb.keyframe_insert(data_path="rotation_quaternion", frame=frame)
                    pb.keyframe_insert(data_path="location", frame=frame)
        self.report({"INFO"}, f"Baked {len(sims)} chain(s), frames {start}-{end}")
        return {"FINISHED"}


class ESTATEBONE_PG_settings(bpy.types.PropertyGroup):
    pattern: bpy.props.StringProperty(name="Bone Name Pattern", default="dyn_*")  # type: ignore[valid-type]
    collection: bpy.props.StringProperty(name="Bone Collection", default="")  # type: ignore[valid-type]
    gravity_scale: bpy.props.FloatProperty(name="Gravity Scale", default=1.0, min=0.0)  # type: ignore[valid-type]
    damping: bpy.props.FloatProperty(name="Damping (1/s)", default=0.5, min=0.0)  # type: ignore[valid-type]
    anchor_strength: bpy.props.FloatProperty(  # type: ignore[valid-type]
        name="Anchor Strength", default=0.1, min=0.0, max=1.0
    )
    stiffness_iterations: bpy.props.IntProperty(  # type: ignore[valid-type]
        name="Stiffness Iterations", default=20, min=1
    )
    immobile: bpy.props.FloatProperty(name="Immobile", default=0.0, min=0.0, max=1.0)  # type: ignore[valid-type]
    substeps: bpy.props.IntProperty(name="Substeps", default=1, min=1)  # type: ignore[valid-type]


class ESTATEBONE_PT_panel(bpy.types.Panel):
    bl_label = "Estate Bone Dynamics"
    bl_idname = "SCENE_PT_estate_bone_dynamics"
    bl_space_type = "PROPERTIES"
    bl_region_type = "WINDOW"
    bl_context = "scene"

    def draw(self, context):
        layout = self.layout
        props = context.scene.estate_bone_dynamics
        layout.prop(props, "pattern")
        layout.prop(props, "collection")
        layout.prop(props, "gravity_scale")
        layout.prop(props, "damping")
        layout.prop(props, "anchor_strength")
        layout.prop(props, "stiffness_iterations")
        layout.prop(props, "immobile")
        layout.prop(props, "substeps")
        layout.operator(ESTATEBONE_OT_bake.bl_idname)


_CLASSES = (ESTATEBONE_PG_settings, ESTATEBONE_OT_bake, ESTATEBONE_PT_panel)


def register():
    for cls in _CLASSES:
        bpy.utils.register_class(cls)
    bpy.types.Scene.estate_bone_dynamics = bpy.props.PointerProperty(type=ESTATEBONE_PG_settings)


def unregister():
    del bpy.types.Scene.estate_bone_dynamics
    for cls in reversed(_CLASSES):
        bpy.utils.unregister_class(cls)


if __name__ == "__main__":
    register()
