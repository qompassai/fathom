//! Estate rig format (`estate-rig/1`) — types, fail-fast
//! validator, writer, and parameter conversion (item-7 iki
//! fold-in, format leg, 2026-12-28).
//!
//! The format is the estate-owned rig contract on the `.iki`
//! v1 shape (zeikar/iki, MIT; mechanism rebuilt natively, no
//! dependency on the TypeScript code): one JSON document of
//! parts with triangle meshes, 1D and 2D warp keyforms,
//! matrix/warp deformer hierarchies, clipping, parameter-keyed
//! occlusion, spring and chain physics, expressions, motions
//! and loops, all driven by declared parameters in the
//! Cubism-standard vocabulary (`StandardParameter` ids, the
//! same ids sumus C4's `estate-faceparams/1` stream emits).
//! Versioned as the estate's own (`estate-rig/1`, version 1);
//! iki is 0.x and still settling, so its versioning is not
//! tracked.
//!
//! Census of record for the conversion surface (this seat,
//! fathom main 6ee4f7a): the Cubism moc3 reader lives in
//! `cubism.rs` (`census_cubism_model`) and the writer in
//! `cubism_write.rs` (`write_cubism_model`, landed at ba5d91e).
//! The writer's spec parser carries its parameter declarations
//! as a `parameters` array of exactly `{id, min, max, default}`
//! objects (closed key set, checked in `cubism_write.rs`), and
//! the reader reports the same triple per parameter id from
//! the moc3 range arrays. [`cubism_parameter_spec`] emits a
//! rig's declarations in exactly that shape, so a rig's
//! parameter set can be declared into a moc3-side model
//! through the writer's own spec surface.
//!
//! Conversion semantics (`estate-faceparams/1` <-> rig):
//! a faceparams value is normalised in [-1, 1] around the
//! parameter's declared default — 0 is the default, +1 is
//! `max`, -1 is `min`, linear on each side of the default,
//! clamped at both ends. The inverse map is the exact
//! algebraic inverse, so a vector round-trips exactly on the
//! ids the rig declares (and exactly at defaults). An id the
//! rig does not declare is refused by name in both
//! directions, never silently dropped.
//!
//! Scope: the format leg only. The pixel-measurement rigger
//! and the driven renderer live in the engine/authoring
//! trees, not in fathom; no image leg is built here.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// The format marker every `estate-rig/1` document carries.
pub const FORMAT_MARKER: &str = "estate-rig/1";
/// The format version this leg reads and writes.
pub const FORMAT_VERSION: u32 = 1;
/// Seconds an absent fade stands for (upstream constant).
pub const DEFAULT_FADE_SECONDS: f64 = 0.4;
/// The loop group a model starts on; `motions` may not use it.
pub const DEFAULT_LOOP: &str = "Idle";
/// Longest label a generator field may hold.
pub const GENERATOR_LABEL_MAX: usize = 128;

/// The standard parameter ids (iki `StandardParameter`, the
/// Cubism-standard vocabulary C4 emits). Left/Right name the
/// character's own side.
pub const STANDARD_PARAMETERS: &[&str] = &[
    "ParamAngleX",
    "ParamAngleY",
    "ParamAngleZ",
    "ParamArmL",
    "ParamArmPoseAngleL",
    "ParamArmPoseAngleR",
    "ParamArmPoseL",
    "ParamArmPoseR",
    "ParamArmR",
    "ParamBodyAngleX",
    "ParamBodyAngleY",
    "ParamBodyAngleZ",
    "ParamBreath",
    "ParamAmbientSway",
    "ParamBrowLAngle",
    "ParamBrowLY",
    "ParamBrowRAngle",
    "ParamBrowRY",
    "ParamCheek",
    "ParamElbowL",
    "ParamElbowR",
    "ParamEyeBallX",
    "ParamEyeBallY",
    "ParamEyeLForm",
    "ParamEyeLOpen",
    "ParamEyeLSmile",
    "ParamEyeRForm",
    "ParamEyeROpen",
    "ParamEyeRSmile",
    "ParamHairBackLift",
    "ParamHairBackSway",
    "ParamHairBackWave",
    "ParamHairFrontLift",
    "ParamHairFrontLiftB",
    "ParamHairSideLift",
    "ParamHairSideWave",
    "ParamHairSwayX",
    "ParamHairSwayZ",
    "ParamMouthCorner",
    "ParamMouthForm",
    "ParamMouthOpenY",
    "ParamMouthWidth",
    "ParamMouthX",
];

/// Parameters a loop clip may never animate (procedural idle).
const LOOP_PROCEDURAL: &[&str] = &[
    "ParamAmbientSway",
    "ParamBreath",
    "ParamEyeLOpen",
    "ParamEyeROpen",
];

/// One path-qualified format refusal. Validation fails fast:
/// the first violation found is the error returned.
#[derive(Debug)]
pub struct RigError(pub String);

impl fmt::Display for RigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RigError {}

fn err(message: impl Into<String>) -> RigError {
    RigError(message.into())
}

// ----------------------------------------------------------------
// Format types (serde field order is the writer's field order)
// ----------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Canvas {
    pub width: f64,
    pub height: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Generator {
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rigger: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Parameter {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub min: f64,
    pub max: f64,
    pub default: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Texture {
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Transform {
    pub x: f64,
    pub y: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<f64>,
    #[serde(rename = "scaleX", default, skip_serializing_if = "Option::is_none")]
    pub scale_x: Option<f64>,
    #[serde(rename = "scaleY", default, skip_serializing_if = "Option::is_none")]
    pub scale_y: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opacity: Option<f64>,
}

/// A deformer transform: the matrix channels only, no opacity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeformerTransform {
    pub x: f64,
    pub y: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<f64>,
    #[serde(rename = "scaleX", default, skip_serializing_if = "Option::is_none")]
    pub scale_x: Option<f64>,
    #[serde(rename = "scaleY", default, skip_serializing_if = "Option::is_none")]
    pub scale_y: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Channel {
    #[serde(rename = "translateX")]
    TranslateX,
    #[serde(rename = "translateY")]
    TranslateY,
    #[serde(rename = "rotate")]
    Rotate,
    #[serde(rename = "scaleX")]
    ScaleX,
    #[serde(rename = "scaleY")]
    ScaleY,
    #[serde(rename = "opacity")]
    Opacity,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Binding {
    pub parameter: String,
    pub channel: Channel,
    pub from: f64,
    pub to: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UvRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TextureRef {
    pub index: usize,
    pub uv: UvRect,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Mesh {
    pub vertices: Vec<f64>,
    pub uvs: Vec<f64>,
    pub indices: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Keyform {
    pub value: f64,
    pub offsets: Vec<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Warp {
    pub parameter: String,
    pub keyforms: Vec<Keyform>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Grid2DKeyform {
    pub offsets: Vec<f64>,
}

/// Two-parameter warp: cell (i, j) at `j * values_x.len() + i`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Grid2DWarp {
    pub parameter: String,
    #[serde(rename = "parameterY")]
    pub parameter_y: String,
    #[serde(rename = "valuesX")]
    pub values_x: Vec<f64>,
    #[serde(rename = "valuesY")]
    pub values_y: Vec<f64>,
    #[serde(rename = "keyforms2d")]
    pub keyforms2d: Vec<Grid2DKeyform>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Clip {
    pub masks: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OcclusionStop {
    pub value: f64,
    pub amount: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Occlusion {
    pub by: Vec<String>,
    pub parameter: String,
    pub stops: Vec<OcclusionStop>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Part {
    pub id: String,
    pub color: [f64; 4],
    pub width: f64,
    pub height: f64,
    pub transform: Transform,
    pub order: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<Binding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub texture: Option<TextureRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deformer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<Mesh>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warps: Vec<Warp>,
    #[serde(default, rename = "warp2d", skip_serializing_if = "Option::is_none")]
    pub warp2d: Option<Grid2DWarp>,
    #[serde(default, rename = "warps2d", skip_serializing_if = "Vec::is_empty")]
    pub warps2d: Vec<Grid2DWarp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clip: Option<Clip>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occlusion: Option<Occlusion>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Pivot {
    pub x: f64,
    pub y: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WarpGrid {
    pub cols: u32,
    pub rows: u32,
    pub points: Vec<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GridKeyform {
    pub value: f64,
    pub offsets: Vec<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GridWarp {
    pub parameter: String,
    pub keyforms: Vec<GridKeyform>,
}

/// One deformer node. `kind` absent or `"matrix"` is a matrix
/// deformer (pivot/transform/bindings); `"warp"` is a warp
/// deformer (grid/warps/warp2d). The validator enforces which
/// fields each kind carries.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Deformer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pivot: Option<Pivot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform: Option<DeformerTransform>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<Binding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grid: Option<WarpGrid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warps: Vec<GridWarp>,
    #[serde(default, rename = "warp2d", skip_serializing_if = "Option::is_none")]
    pub warp2d: Option<Grid2DWarp>,
}

impl Deformer {
    pub fn is_warp(&self) -> bool {
        self.kind.as_deref() == Some("warp")
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PhysicsInput {
    pub parameter: String,
    pub weight: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PhysicsOutput {
    pub parameter: String,
    pub scale: f64,
}

/// A 1D spring rig: exactly one of `input` / `inputs`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Physics {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<PhysicsInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<Vec<PhysicsInput>>,
    pub output: PhysicsOutput,
    pub mass: f64,
    pub stiffness: f64,
    pub damping: f64,
}

impl Physics {
    pub fn inputs(&self) -> Vec<&PhysicsInput> {
        match (&self.input, &self.inputs) {
            (Some(one), None) => vec![one],
            (None, Some(many)) => many.iter().collect(),
            _ => Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Gravity {
    pub angle: f64,
    pub strength: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PhysicsChainSegment {
    pub output: PhysicsOutput,
    #[serde(rename = "restAngle", default, skip_serializing_if = "Option::is_none")]
    pub rest_angle: Option<f64>,
    pub mass: f64,
    pub stiffness: f64,
    pub damping: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PhysicsChain {
    pub id: String,
    #[serde(rename = "anchorDeformer")]
    pub anchor_deformer: String,
    pub gravity: Gravity,
    pub segments: Vec<PhysicsChainSegment>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExpressionParameter {
    pub parameter: String,
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blend: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Expression {
    pub id: String,
    pub description: String,
    #[serde(rename = "fadeIn", default, skip_serializing_if = "Option::is_none")]
    pub fade_in: Option<f64>,
    #[serde(rename = "fadeOut", default, skip_serializing_if = "Option::is_none")]
    pub fade_out: Option<f64>,
    pub parameters: Vec<ExpressionParameter>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MotionCurve {
    pub parameter: String,
    pub keys: Vec<(f64, f64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpolation: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MotionClip {
    pub description: String,
    pub duration: f64,
    #[serde(rename = "fadeIn", default, skip_serializing_if = "Option::is_none")]
    pub fade_in: Option<f64>,
    #[serde(rename = "fadeOut", default, skip_serializing_if = "Option::is_none")]
    pub fade_out: Option<f64>,
    #[serde(default, rename = "loop", skip_serializing_if = "std::ops::Not::not")]
    pub loop_: bool,
    pub curves: Vec<MotionCurve>,
}

/// One complete `estate-rig/1` model.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RigModel {
    pub format: String,
    pub version: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generator: Option<Generator>,
    pub canvas: Canvas,
    pub parameters: Vec<Parameter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub textures: Vec<Texture>,
    pub parts: Vec<Part>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deformers: Vec<Deformer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub physics: Vec<Physics>,
    #[serde(
        default,
        rename = "physicsChains",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub physics_chains: Vec<PhysicsChain>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expressions: Vec<Expression>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub motions: BTreeMap<String, Vec<MotionClip>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub loops: BTreeMap<String, Vec<MotionClip>>,
}

// ----------------------------------------------------------------
// Conversion: estate-faceparams/1 <-> rig, rig -> Cubism spec
// ----------------------------------------------------------------

fn parameter_of<'m>(model: &'m RigModel, id: &str) -> Result<&'m Parameter, RigError> {
    model.parameters.iter().find(|p| p.id == id).ok_or_else(|| {
        err(format!(
            "parameter \"{id}\" is not declared in rig \"{}\"",
            model.name
        ))
    })
}

/// Map a normalised `estate-faceparams/1` vector onto the
/// rig's own parameter values: each value is clamped to
/// [-1, 1], then scaled from the parameter's declared
/// default toward `min` (negative side) or `max` (positive
/// side). Ids the rig does not declare are refused by name.
pub fn faceparams_to_rig(
    model: &RigModel,
    values: &BTreeMap<String, f64>,
) -> Result<BTreeMap<String, f64>, RigError> {
    let mut out = BTreeMap::new();
    for (id, normalised) in values {
        let p = parameter_of(model, id)?;
        if !normalised.is_finite() {
            return Err(err(format!("faceparams value for \"{id}\" is not finite")));
        }
        let n = normalised.clamp(-1.0, 1.0);
        let value = if n >= 0.0 {
            p.default + n * (p.max - p.default)
        } else {
            p.default + n * (p.default - p.min)
        };
        out.insert(id.clone(), value);
    }
    Ok(out)
}

/// The exact inverse of [`faceparams_to_rig`]: rig values
/// are clamped into each parameter's [min, max], then mapped
/// back to the normalised [-1, 1] scale around the default.
/// Ids the rig does not declare are refused by name.
pub fn rig_to_faceparams(
    model: &RigModel,
    values: &BTreeMap<String, f64>,
) -> Result<BTreeMap<String, f64>, RigError> {
    let mut out = BTreeMap::new();
    for (id, value) in values {
        let p = parameter_of(model, id)?;
        if !value.is_finite() {
            return Err(err(format!("rig value for \"{id}\" is not finite")));
        }
        let v = value.clamp(p.min, p.max);
        let n = if v >= p.default {
            if p.max > p.default {
                (v - p.default) / (p.max - p.default)
            } else {
                0.0
            }
        } else if p.default > p.min {
            (v - p.default) / (p.default - p.min)
        } else {
            0.0
        };
        out.insert(id.clone(), n);
    }
    Ok(out)
}

/// The rig's parameter declarations in the shape fathom's
/// Cubism writer consumes: the `parameters` array of a
/// `write_cubism_model` spec, one `{id, min, max, default}`
/// object per parameter in declaration order (values at the
/// writer's f32 precision). The same triple is what the
/// moc3 census reader reports per parameter id.
pub fn cubism_parameter_spec(model: &RigModel) -> Value {
    json!({
        "parameters": model
            .parameters
            .iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "min": p.min as f32,
                    "max": p.max as f32,
                    "default": p.default as f32,
                })
            })
            .collect::<Vec<_>>(),
    })
}

// ----------------------------------------------------------------
// MCP provider surface (Observe class, beside the Cubism tools)
// ----------------------------------------------------------------

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message.into()).with_target("estate rig")
}

fn load_rig_target(config: &Config, args: &Value) -> Result<RigModel, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let text = std::fs::read_to_string(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read rig file {}: {error}", path.display()),
        )
    })?;
    load_model(&text).map_err(|error| invalid(error.to_string()))
}

/// Validate one `estate-rig/1` file under a target root and
/// summarise it, including its Cubism parameter declarations.
pub fn validate_estate_rig(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let model = load_rig_target(config, args)?;
    Ok(json!({
        "cubism_parameters": cubism_parameter_spec(&model),
        "deformers": model.deformers.len(),
        "expressions": model.expressions.len(),
        "format": model.format,
        "loops": model.loops.len(),
        "motions": model.motions.len(),
        "name": model.name,
        "parameters": model.parameters.len(),
        "parts": model.parts.len(),
        "physics": model.physics.len(),
        "physics_chains": model.physics_chains.len(),
        "valid": true,
        "version": model.version,
    }))
}

/// Convert a parameter vector between `estate-faceparams/1`
/// normalised values and the rig's own parameter values.
/// `direction` is `"to_rig"` (the default) or
/// `"to_faceparams"`; `values` maps parameter ids to numbers.
/// Undeclared ids are refused by name.
pub fn convert_estate_rig_parameters(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let model = load_rig_target(config, args)?;
    let direction = args
        .get("direction")
        .and_then(Value::as_str)
        .unwrap_or("to_rig");
    let object = args
        .get("values")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("missing 'values' (an object mapping parameter ids to numbers)"))?;
    let mut values: BTreeMap<String, f64> = BTreeMap::new();
    for (id, value) in object {
        let number = value
            .as_f64()
            .ok_or_else(|| invalid(format!("values.\"{id}\" must be a number")))?;
        values.insert(id.clone(), number);
    }
    let converted = match direction {
        "to_rig" => faceparams_to_rig(&model, &values),
        "to_faceparams" => rig_to_faceparams(&model, &values),
        other => {
            return Err(invalid(format!(
                "direction \"{other}\" must be \"to_rig\" or \"to_faceparams\""
            )));
        }
    }
    .map_err(|error| invalid(error.to_string()))?;
    Ok(json!({
        "direction": direction,
        "values": converted,
    }))
}

// ----------------------------------------------------------------
// Load / validate / write
// ----------------------------------------------------------------

/// Parse JSON text into a model and validate it. Parse
/// failures name the JSON path (via serde_path_to_error);
/// validation failures are the one path-qualified refusal.
pub fn load_model(text: &str) -> Result<RigModel, RigError> {
    let mut de = serde_json::Deserializer::from_str(text);
    let model: RigModel =
        serde_path_to_error::deserialize(&mut de).map_err(|error| err(error.to_string()))?;
    validate(&model)?;
    Ok(model)
}

/// Serialise a validated model. Load -> write -> load is
/// lossless; write -> read -> write is byte-identical.
pub fn write_model(model: &RigModel) -> Result<String, RigError> {
    validate(model)?;
    serde_json::to_string(model).map_err(|error| err(error.to_string()))
}

type ParamRanges<'a> = HashMap<&'a str, (f64, f64)>;

fn declared_range<'a>(
    ranges: &ParamRanges<'a>,
    id: &str,
    path: &str,
) -> Result<(f64, f64), RigError> {
    ranges.get(id).copied().ok_or_else(|| {
        err(format!(
            "{path}.parameter \"{id}\" is not a declared parameter"
        ))
    })
}

fn check_keyform_values(
    path: &str,
    parameter: &str,
    range: (f64, f64),
    values: &[f64],
) -> Result<(), RigError> {
    let (min, max) = range;
    for (i, v) in values.iter().enumerate() {
        if *v < min || *v > max {
            return Err(err(format!(
                "{path}.keyforms[{i}].value {v} is outside parameter \"{parameter}\" range [{min},{max}]"
            )));
        }
    }
    for i in 1..values.len() {
        if values[i] <= values[i - 1] {
            return Err(err(format!(
                "{path}.keyforms must be sorted ascending by value"
            )));
        }
    }
    Ok(())
}

fn validate_warp(
    warp: &Warp,
    path: &str,
    ranges: &ParamRanges<'_>,
    component_count: usize,
) -> Result<(), RigError> {
    let range = declared_range(ranges, &warp.parameter, path)?;
    if warp.keyforms.is_empty() {
        return Err(err(format!("{path}.keyforms must be a non-empty array")));
    }
    for (i, kf) in warp.keyforms.iter().enumerate() {
        if kf.offsets.len() != component_count {
            return Err(err(format!(
                "{path}.keyforms[{i}].offsets length must equal mesh vertices length"
            )));
        }
    }
    check_keyform_values(
        path,
        &warp.parameter,
        range,
        &warp.keyforms.iter().map(|kf| kf.value).collect::<Vec<_>>(),
    )
}

fn validate_grid_warp(
    warp: &GridWarp,
    path: &str,
    ranges: &ParamRanges<'_>,
    component_count: usize,
) -> Result<(), RigError> {
    let range = declared_range(ranges, &warp.parameter, path)?;
    if warp.keyforms.is_empty() {
        return Err(err(format!("{path}.keyforms must be a non-empty array")));
    }
    for (i, kf) in warp.keyforms.iter().enumerate() {
        if kf.offsets.len() != component_count {
            return Err(err(format!(
                "{path}.keyforms[{i}].offsets length must equal grid.points length"
            )));
        }
    }
    check_keyform_values(
        path,
        &warp.parameter,
        range,
        &warp.keyforms.iter().map(|kf| kf.value).collect::<Vec<_>>(),
    )
}

fn validate_grid2d(
    warp: &Grid2DWarp,
    path: &str,
    ranges: &ParamRanges<'_>,
    component_count: usize,
    counted: &str,
) -> Result<(), RigError> {
    let range_x = declared_range(ranges, &warp.parameter, path)?;
    let range_y = ranges
        .get(warp.parameter_y.as_str())
        .copied()
        .ok_or_else(|| {
            err(format!(
                "{path}.parameterY \"{}\" is not a declared parameter",
                warp.parameter_y
            ))
        })?;
    if warp.parameter == warp.parameter_y {
        return Err(err(format!(
            "{path}.parameter and {path}.parameterY must be different (a parameter cannot drive both axes)"
        )));
    }
    for (axis, values, range, name) in [
        ("valuesX", &warp.values_x, range_x, warp.parameter.as_str()),
        (
            "valuesY",
            &warp.values_y,
            range_y,
            warp.parameter_y.as_str(),
        ),
    ] {
        if values.len() < 2 {
            return Err(err(format!(
                "{path}.{axis} must have at least 2 entries (a 2D warp needs >= 2 stops per axis)"
            )));
        }
        for (i, v) in values.iter().enumerate() {
            if *v < range.0 || *v > range.1 {
                return Err(err(format!(
                    "{path}.{axis}[{i}] {v} is outside parameter \"{name}\" range [{},{}]",
                    range.0, range.1
                )));
            }
        }
        for i in 1..values.len() {
            if values[i] <= values[i - 1] {
                return Err(err(format!("{path}.{axis} must be strictly ascending")));
            }
        }
    }
    let expected = warp.values_x.len() * warp.values_y.len();
    if warp.keyforms2d.len() != expected {
        return Err(err(format!(
            "{path}.keyforms2d length {} must equal valuesX.length * valuesY.length = {expected}",
            warp.keyforms2d.len()
        )));
    }
    for (k, kf) in warp.keyforms2d.iter().enumerate() {
        if kf.offsets.len() != component_count {
            return Err(err(format!(
                "{path}.keyforms2d[{k}].offsets length must equal {counted} length"
            )));
        }
    }
    Ok(())
}

fn validate_grid_regularity(grid: &WarpGrid, path: &str) -> Result<(), RigError> {
    const MSG: &str = "must be a regular axis-aligned grid (row 0 top / largest y, column 0 left / smallest x, strictly ordered, nonzero spacing)";
    let (cols, rows) = (grid.cols as usize, grid.rows as usize);
    let points = &grid.points;
    let col_x: Vec<f64> = (0..=cols).map(|c| points[c * 2]).collect();
    let row_y: Vec<f64> = (0..=rows)
        .map(|r| points[(r * (cols + 1)) * 2 + 1])
        .collect();
    for c in 1..=cols {
        if col_x[c] <= col_x[c - 1] {
            return Err(err(format!("{path}.grid.points {MSG}")));
        }
    }
    for r in 1..=rows {
        if row_y[r] >= row_y[r - 1] {
            return Err(err(format!("{path}.grid.points {MSG}")));
        }
    }
    for (r, y) in row_y.iter().enumerate() {
        for (c, x) in col_x.iter().enumerate() {
            let idx = (r * (cols + 1) + c) * 2;
            if (points[idx] - x).abs() > 1e-6 || (points[idx + 1] - y).abs() > 1e-6 {
                return Err(err(format!("{path}.grid.points {MSG}")));
            }
        }
    }
    Ok(())
}

fn validate_mesh(mesh: &Mesh, path: &str) -> Result<(), RigError> {
    let component_count = mesh.vertices.len();
    if !component_count.is_multiple_of(2) {
        return Err(err(format!(
            "{path}.vertices must have an even length (x,y pairs)"
        )));
    }
    if component_count < 6 {
        return Err(err(format!(
            "{path}.vertices must describe at least 3 vertices"
        )));
    }
    let vertex_count = component_count / 2;
    if vertex_count > 65536 {
        return Err(err(format!(
            "{path}.vertices exceeds the 65536-vertex limit"
        )));
    }
    if mesh.uvs.len() != component_count {
        return Err(err(format!("{path}.uvs length must equal vertices length")));
    }
    for (i, uv) in mesh.uvs.iter().enumerate() {
        if *uv < 0.0 || *uv > 1.0 {
            return Err(err(format!("{path}.uvs[{i}] must be a number in 0..1")));
        }
    }
    if mesh.indices.is_empty() || !mesh.indices.len().is_multiple_of(3) {
        return Err(err(format!(
            "{path}.indices length must be a positive multiple of 3"
        )));
    }
    for (i, index) in mesh.indices.iter().enumerate() {
        if *index as usize >= vertex_count {
            return Err(err(format!("{path}.indices[{i}] {index} is out of range")));
        }
    }
    Ok(())
}

fn validate_fade(value: Option<f64>, path: &str) -> Result<(), RigError> {
    if let Some(seconds) = value
        && seconds < 0.0
    {
        return Err(err(format!("{path} must be >= 0")));
    }
    Ok(())
}

fn validate_clip_groups(
    groups: &BTreeMap<String, Vec<MotionClip>>,
    field: &str,
    declared: &HashSet<&str>,
) -> Result<(), RigError> {
    let is_loop = field == "loops";
    if !is_loop && groups.contains_key(DEFAULT_LOOP) {
        return Err(err(format!(
            "motions[\"{DEFAULT_LOOP}\"] is the loop a model starts on: declare it under loops[\"{DEFAULT_LOOP}\"]"
        )));
    }
    for (group, clips) in groups {
        let at = format!("{field}[\"{group}\"]");
        if group.is_empty() {
            return Err(err(format!("{at} group name must be non-empty")));
        }
        if clips.is_empty() {
            return Err(err(format!("{at} must be a non-empty array")));
        }
        for (i, clip) in clips.iter().enumerate() {
            let clip_path = format!("{at}[{i}]");
            if clip.description.trim().is_empty() {
                return Err(err(format!(
                    "{clip_path}.description must contain a non-whitespace character"
                )));
            }
            if clip.duration <= 0.0 {
                return Err(err(format!("{clip_path}.duration must be > 0")));
            }
            for (name, fade) in [("fadeIn", clip.fade_in), ("fadeOut", clip.fade_out)] {
                validate_fade(fade, &format!("{clip_path}.{name}"))?;
                if !is_loop
                    && let Some(seconds) = fade
                    && seconds > clip.duration
                {
                    return Err(err(format!("{clip_path}.{name} must not exceed duration")));
                }
            }
            if clip.curves.is_empty() {
                return Err(err(format!("{clip_path}.curves must be a non-empty array")));
            }
            let mut seen: HashSet<&str> = HashSet::new();
            for (j, curve) in clip.curves.iter().enumerate() {
                let curve_path = format!("{clip_path}.curves[{j}]");
                if !declared.contains(curve.parameter.as_str()) {
                    return Err(err(format!(
                        "{curve_path}.parameter \"{}\" is not a declared parameter",
                        curve.parameter
                    )));
                }
                if is_loop && LOOP_PROCEDURAL.contains(&curve.parameter.as_str()) {
                    return Err(err(format!(
                        "{curve_path}.parameter \"{}\" stays procedural: a loop clip may not animate blink, breath or the ambient sway",
                        curve.parameter
                    )));
                }
                if !seen.insert(curve.parameter.as_str()) {
                    return Err(err(format!(
                        "{curve_path}.parameter \"{}\" duplicates an earlier curve in this clip",
                        curve.parameter
                    )));
                }
                if let Some(interp) = &curve.interpolation
                    && interp != "linear"
                    && interp != "smooth"
                {
                    return Err(err(format!(
                        "{curve_path}.interpolation must be one of linear, smooth"
                    )));
                }
                if curve.keys.is_empty() {
                    return Err(err(format!("{curve_path}.keys must be a non-empty array")));
                }
                let mut previous = f64::NEG_INFINITY;
                for (k, (t, _)) in curve.keys.iter().enumerate() {
                    if *t < 0.0 || *t > clip.duration {
                        return Err(err(format!(
                            "{curve_path}.keys[{k}][0] must be within [0, duration]"
                        )));
                    }
                    if *t <= previous {
                        return Err(err(format!(
                            "{curve_path}.keys[{k}][0] must be greater than the previous key's t"
                        )));
                    }
                    previous = *t;
                }
            }
        }
        if is_loop {
            let first: HashSet<&str> = clips[0]
                .curves
                .iter()
                .map(|c| c.parameter.as_str())
                .collect();
            for (i, clip) in clips.iter().enumerate().skip(1) {
                let own: HashSet<&str> = clip.curves.iter().map(|c| c.parameter.as_str()).collect();
                if own != first {
                    return Err(err(format!(
                        "{at}[{i}] does not animate the same parameters as the group's first clip: every clip of a loop animates the same parameters, so key it at a constant (one key) in the clips that lack it"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Validate a model against every `estate-rig/1` invariant,
/// failing fast with one path-qualified error.
pub fn validate(model: &RigModel) -> Result<(), RigError> {
    if model.format != FORMAT_MARKER {
        return Err(err(format!(
            "format \"{}\" must be \"{FORMAT_MARKER}\"",
            model.format
        )));
    }
    if model.version != FORMAT_VERSION {
        return Err(err(format!(
            "unsupported version {}; expected {FORMAT_VERSION}",
            model.version
        )));
    }
    if model.canvas.width <= 0.0 {
        return Err(err("canvas.width must be > 0"));
    }
    if model.canvas.height <= 0.0 {
        return Err(err("canvas.height must be > 0"));
    }
    if let Some(generator) = &model.generator {
        for (key, label) in [
            ("tool", Some(generator.tool.as_str())),
            ("rigger", generator.rigger.as_deref()),
            ("plugin", generator.plugin.as_deref()),
        ] {
            if let Some(label) = label {
                if label.chars().count() > GENERATOR_LABEL_MAX {
                    return Err(err(format!(
                        "generator.{key} must be at most {GENERATOR_LABEL_MAX} characters"
                    )));
                }
                if label.trim().is_empty() {
                    return Err(err(format!("generator.{key} must not be blank")));
                }
                if label.chars().any(|c| c.is_control()) {
                    return Err(err(format!(
                        "generator.{key} must not contain a control character"
                    )));
                }
            }
        }
    }

    let mut ranges: ParamRanges<'_> = HashMap::new();
    for (i, p) in model.parameters.iter().enumerate() {
        if p.min > p.max {
            return Err(err(format!(
                "parameters[{i}] \"{}\" has min {} greater than max {}",
                p.id, p.min, p.max
            )));
        }
        if ranges.insert(p.id.as_str(), (p.min, p.max)).is_some() {
            return Err(err(format!("duplicate parameter id \"{}\"", p.id)));
        }
    }
    let declared: HashSet<&str> = ranges.keys().copied().collect();

    for (i, texture) in model.textures.iter().enumerate() {
        if !texture.source.starts_with("data:image/") {
            return Err(err(format!(
                "textures[{i}].source must be a data:image/ URI (external sources are not supported yet)"
            )));
        }
    }

    for (i, part) in model.parts.iter().enumerate() {
        let path = format!("parts[{i}]");
        for (j, channel) in part.color.iter().enumerate() {
            if *channel < 0.0 || *channel > 1.0 {
                return Err(err(format!("{path}.color[{j}] must be a number in 0..1")));
            }
        }
        if let Some(texture) = &part.texture {
            if texture.index >= model.textures.len() {
                return Err(err(format!(
                    "{path}.texture.index {} is not a declared texture",
                    texture.index
                )));
            }
            let uv = &texture.uv;
            for (name, v) in [
                ("x", uv.x),
                ("y", uv.y),
                ("width", uv.width),
                ("height", uv.height),
            ] {
                if v < 0.0 || v > 1.0 {
                    return Err(err(format!(
                        "{path}.texture.uv.{name} must be a number in 0..1"
                    )));
                }
            }
            if uv.x + uv.width > 1.0 + 1e-9 || uv.y + uv.height > 1.0 + 1e-9 {
                return Err(err(format!("{path}.texture.uv exceeds atlas bounds")));
            }
        }
        for (j, binding) in part.bindings.iter().enumerate() {
            declared_range(
                &ranges,
                &binding.parameter,
                &format!("{path}.bindings[{j}]"),
            )?;
        }
        let component_count = match &part.mesh {
            Some(mesh) => {
                validate_mesh(mesh, &format!("{path}.mesh"))?;
                mesh.vertices.len()
            }
            None => 0,
        };
        if part.mesh.is_none()
            && (!part.warps.is_empty() || part.warp2d.is_some() || !part.warps2d.is_empty())
        {
            return Err(err(format!("{path}.warps requires a mesh")));
        }
        for (j, warp) in part.warps.iter().enumerate() {
            validate_warp(
                warp,
                &format!("{path}.warps[{j}]"),
                &ranges,
                component_count,
            )?;
        }
        if let Some(warp2d) = &part.warp2d {
            validate_grid2d(
                warp2d,
                &format!("{path}.warp2d"),
                &ranges,
                component_count,
                "mesh.vertices",
            )?;
        }
        for (j, warp2d) in part.warps2d.iter().enumerate() {
            validate_grid2d(
                warp2d,
                &format!("{path}.warps2d[{j}]"),
                &ranges,
                component_count,
                "mesh.vertices",
            )?;
        }
        if let Some(clip) = &part.clip
            && clip.masks.is_empty()
        {
            return Err(err(format!("{path}.clip.masks must not be empty")));
        }
        if let Some(occlusion) = &part.occlusion {
            let opath = format!("{path}.occlusion");
            if occlusion.by.is_empty() {
                return Err(err(format!("{opath}.by must be a non-empty array")));
            }
            let range = declared_range(&ranges, &occlusion.parameter, &opath)?;
            if occlusion.stops.is_empty() {
                return Err(err(format!("{opath}.stops must be a non-empty array")));
            }
            for (k, stop) in occlusion.stops.iter().enumerate() {
                if stop.value < range.0 || stop.value > range.1 {
                    return Err(err(format!(
                        "{opath}.stops[{k}].value {} is outside parameter \"{}\" range [{},{}]",
                        stop.value, occlusion.parameter, range.0, range.1
                    )));
                }
                if stop.amount < 0.0 || stop.amount > 1.0 {
                    return Err(err(format!(
                        "{opath}.stops[{k}].amount must be a number in 0..1"
                    )));
                }
                if k > 0 && stop.value <= occlusion.stops[k - 1].value {
                    return Err(err(format!(
                        "{opath}.stops[{k}].value must be strictly ascending"
                    )));
                }
            }
        }
    }

    let mut part_index: HashMap<&str, usize> = HashMap::new();
    for (i, part) in model.parts.iter().enumerate() {
        if let Some(prev) = part_index.insert(part.id.as_str(), i) {
            return Err(err(format!(
                "parts[{i}].id \"{}\" collides with parts[{prev}].id",
                part.id
            )));
        }
    }

    // Deformers: per-node shape first, hierarchy after.
    let mut deformer_index: HashMap<&str, usize> = HashMap::new();
    for (i, d) in model.deformers.iter().enumerate() {
        let path = format!("deformers[{i}]");
        match d.kind.as_deref() {
            None | Some("matrix") => {
                if d.pivot.is_none() {
                    return Err(err(format!("{path}.pivot must be an object")));
                }
                for (j, binding) in d.bindings.iter().enumerate() {
                    if binding.channel == Channel::Opacity {
                        return Err(err(format!(
                            "{path}.bindings[{j}].channel \"opacity\" is not supported on a deformer"
                        )));
                    }
                    declared_range(
                        &ranges,
                        &binding.parameter,
                        &format!("{path}.bindings[{j}]"),
                    )?;
                }
            }
            Some("warp") => {
                let grid = d
                    .grid
                    .as_ref()
                    .ok_or_else(|| err(format!("{path}.grid must be an object")))?;
                if grid.cols == 0 {
                    return Err(err(format!("{path}.grid.cols must be a positive integer")));
                }
                if grid.rows == 0 {
                    return Err(err(format!("{path}.grid.rows must be a positive integer")));
                }
                let expected = 2 * (grid.cols as usize + 1) * (grid.rows as usize + 1);
                if grid.points.len() != expected {
                    return Err(err(format!(
                        "{path}.grid.points length {} must equal 2*(cols+1)*(rows+1) = {expected}",
                        grid.points.len()
                    )));
                }
                validate_grid_regularity(grid, &path)?;
                if !d.warps.is_empty() && d.warp2d.is_some() {
                    return Err(err(format!(
                        "{path}: a warp deformer declares only one of warps (1D) or warp2d (2D), not both"
                    )));
                }
                let mut seen: HashMap<&str, usize> = HashMap::new();
                for (j, warp) in d.warps.iter().enumerate() {
                    validate_grid_warp(
                        warp,
                        &format!("{path}.warps[{j}]"),
                        &ranges,
                        grid.points.len(),
                    )?;
                    if let Some(first) = seen.insert(warp.parameter.as_str(), j) {
                        return Err(err(format!(
                            "{path}.warps[{j}].parameter \"{}\" is already driven by warps[{first}] (one grid warp per parameter)",
                            warp.parameter
                        )));
                    }
                }
                if let Some(warp2d) = &d.warp2d {
                    validate_grid2d(
                        warp2d,
                        &format!("{path}.warp2d"),
                        &ranges,
                        grid.points.len(),
                        "grid.points",
                    )?;
                }
            }
            Some(other) => {
                return Err(err(format!(
                    "{path}.kind \"{other}\" is not a known deformer kind"
                )));
            }
        }
        if deformer_index.insert(d.id.as_str(), i).is_some() {
            return Err(err(format!(
                "deformers[{i}].id \"{}\" collides with a previous deformer id",
                d.id
            )));
        }
        if part_index.contains_key(d.id.as_str()) {
            return Err(err(format!(
                "deformers[{i}].id \"{}\" collides with a part id",
                d.id
            )));
        }
    }

    let deformer_by_id: HashMap<&str, &Deformer> =
        model.deformers.iter().map(|d| (d.id.as_str(), d)).collect();
    for (i, d) in model.deformers.iter().enumerate() {
        let Some(parent_id) = &d.parent else { continue };
        if *parent_id == d.id {
            return Err(err(format!(
                "deformers[{i}].parent \"{parent_id}\" is a self-reference"
            )));
        }
        let parent = deformer_by_id.get(parent_id.as_str()).ok_or_else(|| {
            err(format!(
                "deformers[{i}].parent \"{parent_id}\" is not a declared deformer"
            ))
        })?;
        if parent.is_warp() {
            if d.is_warp() {
                return Err(err(format!(
                    "deformers[{i}].parent \"{parent_id}\" must be a matrix deformer (warp deformers cannot be nested under a warp deformer)"
                )));
            }
            let grid = parent.grid.as_ref().expect("warp deformer grid validated");
            let (cols, rows) = (grid.cols as usize, grid.rows as usize);
            let points = &grid.points;
            let (x_min, x_max) = (points[0], points[2 * cols]);
            let (y_max, y_min) = (points[1], points[(rows * (cols + 1)) * 2 + 1]);
            let pivot = d.pivot.as_ref().expect("matrix deformer pivot validated");
            if pivot.x < x_min || pivot.x > x_max || pivot.y < y_min || pivot.y > y_max {
                return Err(err(format!(
                    "deformers[{i}].pivot ({}, {}) lies outside its warp parent \"{parent_id}\" rest grid x {x_min}..{x_max}, y {y_min}..{y_max}",
                    pivot.x, pivot.y
                )));
            }
        }
    }
    for d in &model.deformers {
        let mut visited: HashSet<&str> = HashSet::new();
        let mut current = Some(d);
        while let Some(node) = current {
            if !visited.insert(node.id.as_str()) {
                return Err(err(format!(
                    "deformers contain a cycle involving \"{}\"",
                    node.id
                )));
            }
            current = node
                .parent
                .as_deref()
                .and_then(|id| deformer_by_id.get(id).copied());
        }
    }

    for (i, part) in model.parts.iter().enumerate() {
        if let Some(reference) = &part.deformer {
            let target = deformer_by_id.get(reference.as_str()).ok_or_else(|| {
                err(format!(
                    "parts[{i}].deformer \"{reference}\" is not a declared deformer"
                ))
            })?;
            if target.is_warp() && part.mesh.is_none() {
                return Err(err(format!(
                    "parts[{i}].deformer \"{reference}\" is a warp deformer and requires parts[{i}].mesh"
                )));
            }
        }
    }

    for (i, part) in model.parts.iter().enumerate() {
        let Some(clip) = &part.clip else { continue };
        let mut seen: HashSet<&str> = HashSet::new();
        for (j, mask_id) in clip.masks.iter().enumerate() {
            let at = format!("parts[{i}].clip.masks[{j}]");
            if *mask_id == part.id {
                return Err(err(format!("{at} \"{mask_id}\" cannot clip itself")));
            }
            if !seen.insert(mask_id.as_str()) {
                return Err(err(format!(
                    "{at} \"{mask_id}\" is a duplicate mask reference"
                )));
            }
            let mask = part_index
                .get(mask_id.as_str())
                .map(|index| &model.parts[*index])
                .ok_or_else(|| err(format!("{at} \"{mask_id}\" is not a declared part")))?;
            if mask.mesh.is_none() {
                return Err(err(format!(
                    "{at} \"{mask_id}\" must reference a part with a mesh"
                )));
            }
            if mask.clip.is_some() {
                return Err(err(format!(
                    "{at} \"{mask_id}\" is itself clipped; nested masks are not supported"
                )));
            }
        }
    }

    // Physics rigs and chains.
    let mut physics_outputs: HashSet<&str> = HashSet::new();
    let mut physics_inputs: HashSet<&str> = HashSet::new();
    let mut physics_ids: HashSet<&str> = HashSet::new();
    for (i, rig) in model.physics.iter().enumerate() {
        let path = format!("physics[{i}]");
        match (&rig.input, &rig.inputs) {
            (Some(_), Some(_)) => {
                return Err(err(format!(
                    "{path}: a physics rig declares only one of input or inputs, not both"
                )));
            }
            (None, None) => {
                return Err(err(format!(
                    "{path}: a physics rig must declare input or inputs"
                )));
            }
            (None, Some(many)) if many.is_empty() => {
                return Err(err(format!("{path}.inputs must be a non-empty array")));
            }
            _ => {}
        }
        let inputs = rig.inputs();
        let mut seen: HashSet<&str> = HashSet::new();
        for (j, input) in inputs.iter().enumerate() {
            if !declared.contains(input.parameter.as_str()) {
                return Err(err(format!(
                    "{path}.inputs[{j}].parameter \"{}\" is not a declared parameter",
                    input.parameter
                )));
            }
            if !seen.insert(input.parameter.as_str()) {
                return Err(err(format!(
                    "{path}.inputs[{j}].parameter \"{}\" duplicates an earlier input",
                    input.parameter
                )));
            }
            if let Some(mode) = &input.mode
                && mode != "follow"
                && mode != "lag"
            {
                return Err(err(format!(
                    "{path}.inputs[{j}].mode must be \"follow\" or \"lag\""
                )));
            }
            physics_inputs.insert(input.parameter.as_str());
        }
        if !declared.contains(rig.output.parameter.as_str()) {
            return Err(err(format!(
                "{path}.output.parameter \"{}\" is not a declared parameter",
                rig.output.parameter
            )));
        }
        if rig.mass <= 0.0 {
            return Err(err(format!("{path}.mass must be > 0")));
        }
        if rig.stiffness <= 0.0 {
            return Err(err(format!("{path}.stiffness must be > 0")));
        }
        if rig.damping < 0.0 {
            return Err(err(format!("{path}.damping must be >= 0")));
        }
        for (j, input) in inputs.iter().enumerate() {
            if input.parameter == rig.output.parameter {
                return Err(err(format!(
                    "{path}: inputs[{j}].parameter and output.parameter must differ (anti-feedback)"
                )));
            }
        }
        if !physics_ids.insert(rig.id.as_str()) {
            return Err(err(format!(
                "physics[{i}].id \"{}\" duplicates an earlier physics rig id",
                rig.id
            )));
        }
        if !physics_outputs.insert(rig.output.parameter.as_str()) {
            return Err(err(format!(
                "physics[{i}].output.parameter \"{}\" is already an output of another physics rig",
                rig.output.parameter
            )));
        }
    }

    let matrix_deformers: HashSet<&str> = model
        .deformers
        .iter()
        .filter(|d| !d.is_warp())
        .map(|d| d.id.as_str())
        .collect();
    for (i, chain) in model.physics_chains.iter().enumerate() {
        let path = format!("physicsChains[{i}]");
        if chain.gravity.strength < 0.0 {
            return Err(err(format!("{path}.gravity.strength must be >= 0")));
        }
        if !matrix_deformers.contains(chain.anchor_deformer.as_str()) {
            return Err(err(format!(
                "{path}.anchorDeformer \"{}\" must reference a declared matrix deformer",
                chain.anchor_deformer
            )));
        }
        if chain.segments.is_empty() {
            return Err(err(format!("{path}.segments must be non-empty")));
        }
        for (j, segment) in chain.segments.iter().enumerate() {
            let spath = format!("{path}.segments[{j}]");
            if !declared.contains(segment.output.parameter.as_str()) {
                return Err(err(format!(
                    "{spath}.output.parameter \"{}\" is not a declared parameter",
                    segment.output.parameter
                )));
            }
            if segment.mass <= 0.0 {
                return Err(err(format!("{spath}.mass must be > 0")));
            }
            if segment.stiffness < 0.0 {
                return Err(err(format!("{spath}.stiffness must be >= 0")));
            }
            if segment.damping < 0.0 {
                return Err(err(format!("{spath}.damping must be >= 0")));
            }
            if !physics_outputs.insert(segment.output.parameter.as_str()) {
                return Err(err(format!(
                    "{spath}.output.parameter \"{}\" is already an output of another physics rig",
                    segment.output.parameter
                )));
            }
        }
        if !physics_ids.insert(chain.id.as_str()) {
            return Err(err(format!(
                "physicsChains[{i}].id \"{}\" duplicates an earlier physics rig id",
                chain.id
            )));
        }
        // Anchor feedback: a segment output that drives the
        // anchor (or an ancestor) would feed its own chain.
        let mut driving: HashSet<&str> = HashSet::new();
        let mut current = deformer_by_id.get(chain.anchor_deformer.as_str()).copied();
        while let Some(node) = current {
            for binding in &node.bindings {
                driving.insert(binding.parameter.as_str());
            }
            for warp in &node.warps {
                driving.insert(warp.parameter.as_str());
            }
            if let Some(warp2d) = &node.warp2d {
                driving.insert(warp2d.parameter.as_str());
                driving.insert(warp2d.parameter_y.as_str());
            }
            current = node
                .parent
                .as_deref()
                .and_then(|id| deformer_by_id.get(id).copied());
        }
        for (j, segment) in chain.segments.iter().enumerate() {
            if driving.contains(segment.output.parameter.as_str()) {
                return Err(err(format!(
                    "physicsChains[{i}].segments[{j}].output.parameter \"{}\" feeds its own anchor deformer chain (feedback)",
                    segment.output.parameter
                )));
            }
        }
    }
    for (i, rig) in model.physics.iter().enumerate() {
        if physics_inputs.contains(rig.output.parameter.as_str()) {
            return Err(err(format!(
                "physics[{i}].output.parameter \"{}\" is used as a physics input (feedback loops are not supported)",
                rig.output.parameter
            )));
        }
    }

    // Occlusion cross-checks (after physics outputs are known).
    let clip_masks: HashSet<&str> = model
        .parts
        .iter()
        .flat_map(|p| {
            p.clip
                .iter()
                .flat_map(|c| c.masks.iter().map(|m| m.as_str()))
        })
        .collect();
    for (i, part) in model.parts.iter().enumerate() {
        let Some(occlusion) = &part.occlusion else {
            continue;
        };
        let base = format!("parts[{i}].occlusion");
        if part.clip.is_some() {
            return Err(err(format!(
                "{base} cannot be combined with parts[{i}].clip"
            )));
        }
        if clip_masks.contains(part.id.as_str()) {
            return Err(err(format!("{base} cannot be declared on a clip mask")));
        }
        if physics_outputs.contains(occlusion.parameter.as_str()) {
            return Err(err(format!(
                "{base}.parameter \"{}\" is a physics output; an occlusion amount cannot be keyed on one",
                occlusion.parameter
            )));
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for (j, by_id) in occlusion.by.iter().enumerate() {
            let at = format!("{base}.by[{j}]");
            if *by_id == part.id {
                return Err(err(format!("{at} \"{by_id}\" cannot occlude itself")));
            }
            if !seen.insert(by_id.as_str()) {
                return Err(err(format!(
                    "{at} \"{by_id}\" is a duplicate occluder reference"
                )));
            }
            let occluder = part_index
                .get(by_id.as_str())
                .map(|index| &model.parts[*index])
                .ok_or_else(|| err(format!("{at} \"{by_id}\" is not a declared part")))?;
            if occluder.mesh.is_none() {
                return Err(err(format!(
                    "{at} \"{by_id}\" must reference a part with a mesh"
                )));
            }
            if occluder.clip.is_some() {
                return Err(err(format!(
                    "{at} \"{by_id}\" is clipped; a clipped part cannot occlude"
                )));
            }
            if occluder.occlusion.is_some() {
                return Err(err(format!(
                    "{at} \"{by_id}\" is itself occluded; an occluder cannot be occluded"
                )));
            }
        }
    }

    // Expressions.
    let mut expression_ids: HashSet<&str> = HashSet::new();
    for (i, expression) in model.expressions.iter().enumerate() {
        let path = format!("expressions[{i}]");
        if expression.description.trim().is_empty() {
            return Err(err(format!(
                "{path}.description must contain a non-whitespace character"
            )));
        }
        validate_fade(expression.fade_in, &format!("{path}.fadeIn"))?;
        validate_fade(expression.fade_out, &format!("{path}.fadeOut"))?;
        if expression.parameters.is_empty() {
            return Err(err(format!("{path}.parameters must be a non-empty array")));
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for (j, entry) in expression.parameters.iter().enumerate() {
            if !declared.contains(entry.parameter.as_str()) {
                return Err(err(format!(
                    "{path}.parameters[{j}].parameter \"{}\" is not a declared parameter",
                    entry.parameter
                )));
            }
            if !seen.insert(entry.parameter.as_str()) {
                return Err(err(format!(
                    "{path}.parameters[{j}].parameter \"{}\" duplicates an earlier parameter in this expression",
                    entry.parameter
                )));
            }
            if let Some(blend) = &entry.blend
                && blend != "add"
                && blend != "multiply"
                && blend != "overwrite"
            {
                return Err(err(format!(
                    "{path}.parameters[{j}].blend must be one of add, multiply, overwrite"
                )));
            }
        }
        if !expression_ids.insert(expression.id.as_str()) {
            return Err(err(format!(
                "expressions[{i}].id \"{}\" duplicates an earlier expression id",
                expression.id
            )));
        }
    }

    validate_clip_groups(&model.motions, "motions", &declared)?;
    validate_clip_groups(&model.loops, "loops", &declared)?;
    Ok(())
}

// ----------------------------------------------------------------
// Tests
// ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn param(id: &str, min: f64, max: f64, default: f64) -> Parameter {
        Parameter {
            id: id.to_string(),
            name: None,
            min,
            max,
            default,
        }
    }

    fn quad_mesh() -> Mesh {
        Mesh {
            vertices: vec![-0.5, -0.5, 0.5, -0.5, 0.5, 0.5, -0.5, 0.5],
            uvs: vec![0.0, 1.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0],
            indices: vec![0, 1, 2, 0, 2, 3],
        }
    }

    fn base_part(id: &str, order: f64) -> Part {
        Part {
            id: id.to_string(),
            color: [1.0, 1.0, 1.0, 1.0],
            width: 100.0,
            height: 100.0,
            transform: Transform {
                x: 0.0,
                y: 0.0,
                rotation: None,
                scale_x: None,
                scale_y: None,
                opacity: None,
            },
            order,
            bindings: Vec::new(),
            texture: None,
            deformer: None,
            mesh: None,
            warps: Vec::new(),
            warp2d: None,
            warps2d: Vec::new(),
            clip: None,
            occlusion: None,
        }
    }

    /// The specimen: mesh + 2D warp on the face plate, a
    /// matrix deformer, a warp deformer, a clipped iris, one
    /// spring physics rig, one expression, one motion, one
    /// loop.
    fn specimen() -> RigModel {
        let mut face = base_part("face", 0.0);
        face.mesh = Some(quad_mesh());
        face.texture = Some(TextureRef {
            index: 0,
            uv: UvRect {
                x: 0.0,
                y: 0.0,
                width: 1.0,
                height: 1.0,
            },
        });
        face.deformer = Some("headWarp".to_string());
        face.warp2d = Some(Grid2DWarp {
            parameter: "ParamAngleX".to_string(),
            parameter_y: "ParamAngleY".to_string(),
            values_x: vec![-30.0, 0.0, 30.0],
            values_y: vec![-30.0, 0.0, 30.0],
            keyforms2d: (0..9)
                .map(|_| Grid2DKeyform {
                    offsets: vec![0.0; 8],
                })
                .collect(),
        });

        let mut eye = base_part("eyeL", 1.0);
        eye.mesh = Some(quad_mesh());
        eye.deformer = Some("head".to_string());
        eye.warps = vec![Warp {
            parameter: "ParamEyeLOpen".to_string(),
            keyforms: vec![
                Keyform {
                    value: 0.0,
                    offsets: vec![0.0, 0.4, 0.0, 0.4, 0.0, 0.4, 0.0, 0.4],
                },
                Keyform {
                    value: 1.0,
                    offsets: vec![0.0; 8],
                },
            ],
        }];

        let mut iris = base_part("irisL", 2.0);
        iris.mesh = Some(quad_mesh());
        iris.deformer = Some("head".to_string());
        iris.bindings = vec![
            Binding {
                parameter: "ParamEyeBallX".to_string(),
                channel: Channel::TranslateX,
                from: -4.0,
                to: 4.0,
            },
            Binding {
                parameter: "ParamEyeBallY".to_string(),
                channel: Channel::TranslateY,
                from: -2.0,
                to: 2.0,
            },
        ];
        iris.clip = Some(Clip {
            masks: vec!["eyeL".to_string()],
        });

        let mut mouth = base_part("mouth", 3.0);
        mouth.mesh = Some(quad_mesh());
        mouth.deformer = Some("head".to_string());
        mouth.warps = vec![Warp {
            parameter: "ParamMouthOpenY".to_string(),
            keyforms: vec![
                Keyform {
                    value: 0.0,
                    offsets: vec![0.0; 8],
                },
                Keyform {
                    value: 1.0,
                    offsets: vec![0.0, -0.2, 0.0, -0.2, 0.0, 0.3, 0.0, 0.3],
                },
            ],
        }];

        let mut hair = base_part("hairFront", 4.0);
        hair.mesh = Some(quad_mesh());
        hair.bindings = vec![Binding {
            parameter: "ParamHairSwayX".to_string(),
            channel: Channel::TranslateX,
            from: -6.0,
            to: 6.0,
        }];

        RigModel {
            format: FORMAT_MARKER.to_string(),
            version: FORMAT_VERSION,
            name: "specimen".to_string(),
            generator: Some(Generator {
                tool: "fathom-rig@test".to_string(),
                rigger: None,
                plugin: None,
            }),
            canvas: Canvas {
                width: 800.0,
                height: 800.0,
            },
            parameters: vec![
                param("ParamAngleX", -30.0, 30.0, 0.0),
                param("ParamAngleY", -30.0, 30.0, 0.0),
                param("ParamEyeBallX", -1.0, 1.0, 0.0),
                param("ParamEyeBallY", -1.0, 1.0, 0.0),
                param("ParamEyeLOpen", 0.0, 1.0, 1.0),
                param("ParamMouthOpenY", 0.0, 1.0, 0.0),
                param("ParamCheek", 0.0, 1.0, 0.0),
                param("ParamHairSwayX", -1.0, 1.0, 0.0),
            ],
            textures: vec![Texture {
                source: "data:image/png;base64,AAAA".to_string(),
            }],
            parts: vec![face, eye, iris, mouth, hair],
            deformers: vec![
                Deformer {
                    kind: None,
                    id: "head".to_string(),
                    parent: None,
                    pivot: Some(Pivot { x: 0.0, y: 0.0 }),
                    transform: None,
                    bindings: vec![Binding {
                        parameter: "ParamAngleX".to_string(),
                        channel: Channel::Rotate,
                        from: -8.0,
                        to: 8.0,
                    }],
                    grid: None,
                    warps: Vec::new(),
                    warp2d: None,
                },
                Deformer {
                    kind: Some("warp".to_string()),
                    id: "headWarp".to_string(),
                    parent: Some("head".to_string()),
                    pivot: None,
                    transform: None,
                    bindings: Vec::new(),
                    grid: Some(WarpGrid {
                        cols: 2,
                        rows: 2,
                        points: vec![
                            -100.0, 100.0, 0.0, 100.0, 100.0, 100.0, //
                            -100.0, 0.0, 0.0, 0.0, 100.0, 0.0, //
                            -100.0, -100.0, 0.0, -100.0, 100.0, -100.0,
                        ],
                    }),
                    warps: vec![GridWarp {
                        parameter: "ParamAngleX".to_string(),
                        keyforms: vec![
                            GridKeyform {
                                value: -30.0,
                                offsets: vec![0.0; 18],
                            },
                            GridKeyform {
                                value: 30.0,
                                offsets: vec![0.0; 18],
                            },
                        ],
                    }],
                    warp2d: None,
                },
            ],
            physics: vec![Physics {
                id: "hairSpring".to_string(),
                input: Some(PhysicsInput {
                    parameter: "ParamAngleX".to_string(),
                    weight: 1.0,
                    mode: None,
                }),
                inputs: None,
                output: PhysicsOutput {
                    parameter: "ParamHairSwayX".to_string(),
                    scale: 0.5,
                },
                mass: 1.0,
                stiffness: 10.0,
                damping: 1.0,
            }],
            physics_chains: Vec::new(),
            expressions: vec![Expression {
                id: "smile".to_string(),
                description: "a gentle smile".to_string(),
                fade_in: None,
                fade_out: None,
                parameters: vec![ExpressionParameter {
                    parameter: "ParamCheek".to_string(),
                    value: 1.0,
                    blend: Some("add".to_string()),
                }],
            }],
            motions: BTreeMap::from([(
                "Nod".to_string(),
                vec![MotionClip {
                    description: "nod once".to_string(),
                    duration: 1.0,
                    fade_in: None,
                    fade_out: None,
                    loop_: false,
                    curves: vec![MotionCurve {
                        parameter: "ParamAngleY".to_string(),
                        keys: vec![(0.0, 0.0), (0.5, 10.0), (1.0, 0.0)],
                        interpolation: Some("smooth".to_string()),
                    }],
                }],
            )]),
            loops: BTreeMap::from([(
                "Idle".to_string(),
                vec![MotionClip {
                    description: "idle sway".to_string(),
                    duration: 2.0,
                    fade_in: None,
                    fade_out: None,
                    loop_: true,
                    curves: vec![MotionCurve {
                        parameter: "ParamAngleX".to_string(),
                        keys: vec![(0.0, -5.0), (2.0, 5.0)],
                        interpolation: None,
                    }],
                }],
            )]),
        }
    }

    #[test]
    fn specimen_validates() {
        validate(&specimen()).expect("specimen must validate");
    }

    #[test]
    fn round_trip_is_byte_identical() {
        let model = specimen();
        let first = write_model(&model).expect("write");
        let back = load_model(&first).expect("read back");
        assert_eq!(back, model);
        let second = write_model(&back).expect("write again");
        assert_eq!(first, second);
    }

    #[test]
    fn faceparams_round_trip_reproduces_input() {
        let model = specimen();
        let input: BTreeMap<String, f64> = BTreeMap::from([
            ("ParamAngleX".to_string(), 0.5),
            ("ParamEyeLOpen".to_string(), -1.0),
            ("ParamMouthOpenY".to_string(), 0.25),
        ]);
        let rig_values = faceparams_to_rig(&model, &input).expect("to rig");
        assert_eq!(rig_values["ParamAngleX"], 15.0);
        assert_eq!(rig_values["ParamEyeLOpen"], 0.0);
        assert_eq!(rig_values["ParamMouthOpenY"], 0.25);
        let back = rig_to_faceparams(&model, &rig_values).expect("back");
        assert_eq!(back, input);
    }

    #[test]
    fn faceparams_defaults_are_exact() {
        let model = specimen();
        let zeros: BTreeMap<String, f64> = model
            .parameters
            .iter()
            .map(|p| (p.id.clone(), 0.0))
            .collect();
        let rig_values = faceparams_to_rig(&model, &zeros).expect("to rig");
        for p in &model.parameters {
            assert_eq!(rig_values[&p.id], p.default, "default for {}", p.id);
        }
        let back = rig_to_faceparams(&model, &rig_values).expect("back");
        assert_eq!(back, zeros);
    }

    #[test]
    fn faceparams_clamps_to_declared_range() {
        let model = specimen();
        let input: BTreeMap<String, f64> = BTreeMap::from([("ParamAngleX".to_string(), 4.0)]);
        let rig_values = faceparams_to_rig(&model, &input).expect("to rig");
        assert_eq!(rig_values["ParamAngleX"], 30.0);
    }

    #[test]
    fn undeclared_ids_are_refused_by_name() {
        let model = specimen();
        let input: BTreeMap<String, f64> = BTreeMap::from([("ParamNope".to_string(), 0.5)]);
        let error = faceparams_to_rig(&model, &input).unwrap_err();
        assert!(error.to_string().contains("ParamNope"), "{error}");
        let error = rig_to_faceparams(&model, &input).unwrap_err();
        assert!(error.to_string().contains("ParamNope"), "{error}");
    }

    #[test]
    fn cubism_spec_matches_writer_shape() {
        let model = specimen();
        let spec = cubism_parameter_spec(&model);
        let rows = spec["parameters"].as_array().expect("parameters array");
        assert_eq!(rows.len(), model.parameters.len());
        for (row, p) in rows.iter().zip(&model.parameters) {
            let keys: HashSet<&str> = row
                .as_object()
                .expect("row object")
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(keys, HashSet::from(["id", "min", "max", "default"]));
            assert_eq!(row["id"], json!(p.id));
            assert_eq!(row["min"], json!(p.min as f32));
            assert_eq!(row["max"], json!(p.max as f32));
            assert_eq!(row["default"], json!(p.default as f32));
        }
    }

    #[test]
    fn bad_keyform_value_is_refused_by_name() {
        let mut model = specimen();
        model.parts[3].warps[0].keyforms[1].value = 2.0;
        let error = validate(&model).unwrap_err();
        assert!(
            error.to_string().contains("ParamMouthOpenY")
                && error.to_string().contains("parts[3].warps[0]"),
            "{error}"
        );
    }

    #[test]
    fn bad_binding_parameter_is_refused_by_name() {
        let mut model = specimen();
        model.parts[2].bindings[0].parameter = "ParamNope".to_string();
        let error = validate(&model).unwrap_err();
        assert!(error.to_string().contains("ParamNope"), "{error}");
    }

    #[test]
    fn bottom_row_first_grid_is_refused() {
        let mut model = specimen();
        // Rewrite the warp grid bottom row first.
        model.deformers[1].grid.as_mut().unwrap().points = vec![
            -100.0, -100.0, 0.0, -100.0, 100.0, -100.0, //
            -100.0, 0.0, 0.0, 0.0, 100.0, 0.0, //
            -100.0, 100.0, 0.0, 100.0, 100.0, 100.0,
        ];
        let error = validate(&model).unwrap_err();
        assert!(
            error.to_string().contains("regular axis-aligned grid"),
            "{error}"
        );
    }

    #[test]
    fn warp_under_warp_is_refused() {
        let mut model = specimen();
        let mut nested = model.deformers[1].clone();
        nested.id = "nestedWarp".to_string();
        nested.parent = Some("headWarp".to_string());
        model.deformers.push(nested);
        let error = validate(&model).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("warp deformers cannot be nested"),
            "{error}"
        );
    }

    #[test]
    fn physics_input_equal_output_is_refused() {
        let mut model = specimen();
        model.physics[0].input.as_mut().unwrap().parameter = "ParamHairSwayX".to_string();
        let error = validate(&model).unwrap_err();
        assert!(error.to_string().contains("must differ"), "{error}");
    }

    #[test]
    fn malformed_json_is_refused() {
        let error = load_model("{not json").unwrap_err();
        assert!(!error.to_string().is_empty());
    }

    #[test]
    fn wrong_format_marker_is_refused() {
        let text = write_model(&specimen())
            .expect("write")
            .replace(FORMAT_MARKER, "iki/1");
        let error = load_model(&text).unwrap_err();
        assert!(error.to_string().contains(FORMAT_MARKER), "{error}");
    }

    #[test]
    fn clip_mask_without_mesh_is_refused() {
        let mut model = specimen();
        model.parts[1].mesh = None;
        model.parts[1].warps.clear();
        let error = validate(&model).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("must reference a part with a mesh"),
            "{error}"
        );
    }

    #[test]
    fn loop_animating_breath_is_refused() {
        let mut model = specimen();
        model.parameters.push(param("ParamBreath", 0.0, 1.0, 0.0));
        model.loops.get_mut("Idle").unwrap()[0].curves[0].parameter = "ParamBreath".to_string();
        let error = validate(&model).unwrap_err();
        assert!(error.to_string().contains("stays procedural"), "{error}");
    }

    #[test]
    fn standard_parameters_cover_the_c4_vocabulary() {
        for id in [
            "ParamAngleX",
            "ParamEyeLOpen",
            "ParamEyeROpen",
            "ParamMouthOpenY",
            "ParamCheek",
            "ParamBreath",
            "ParamHairSwayX",
        ] {
            assert!(STANDARD_PARAMETERS.contains(&id), "{id}");
        }
    }
}
