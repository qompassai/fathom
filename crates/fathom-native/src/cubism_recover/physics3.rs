//! CubismPhysicsController rig → physics3.json (work item W5).
//!
//! Field layouts come from the title's Managed DLL metadata via
//! `unity_expand` (no SDK source read). The field → JSON mapping
//! follows the physics3 schema (dossier §2) and is checked
//! against NTRaholic, which ships physics3.json TextAssets and
//! the serialized controllers for the same models (SPEC §6 Q2,
//! the paired oracle). Mapping facts:
//! - SubRigs[i] → PhysicsSettings[i]; Id "PhysicsSetting{i+1}"
//!   (the editor's naming; dictionary display names do not
//!   survive import and are emitted empty).
//! - Input: SourceId → Source.Id, Weight, SourceComponent →
//!   Type, IsInverted → Reflect. ScaleOfTranslation / AngleScale
//!   are runtime values the importer derives and are not emitted.
//! - Output: DestinationId → Destination.Id, ParticleIndex →
//!   VertexIndex, the scale of the output's own component
//!   (TranslationScale.x / .y, or AngleScale) → Scale, Weight,
//!   SourceComponent → Type, IsInverted → Reflect.
//! - Particles → Vertices; Normalization tuplets as-is; rig
//!   Gravity / Wind → Meta.EffectiveForces; Fps → Meta.Fps when
//!   non-zero.
//! - SourceComponent codes: 0 = X, 1 = Y, 2 = Angle — confirmed
//!   by the oracle comparison, recorded in the rung report.

use serde_json::{Value, json};

use super::motion3::num;

/// Read a decoded `{"@r4": hex}` float.
pub(super) fn float(value: Option<&Value>) -> Result<f64, String> {
    let hex = value
        .and_then(|v| v.get("@r4"))
        .and_then(Value::as_str)
        .ok_or("expected a float field")?;
    let bits = u32::from_str_radix(hex, 16).map_err(|_| "float bits are not hex")?;
    Ok(f64::from(f32::from_bits(bits)))
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value, String> {
    value
        .get(key)
        .ok_or_else(|| format!("rig field {key} missing"))
}

fn component_name(value: &Value) -> Result<&'static str, String> {
    match value.as_i64() {
        Some(0) => Ok("X"),
        Some(1) => Ok("Y"),
        Some(2) => Ok("Angle"),
        other => Err(format!("SourceComponent {other:?} is not X / Y / Angle")),
    }
}

fn vec2(value: &Value) -> Result<(f64, f64), String> {
    Ok((float(value.get("x"))?, float(value.get("y"))?))
}

fn tuplet(value: &Value) -> Result<Value, String> {
    Ok(json!({
        "Default": num(float(value.get("Default"))?),
        "Maximum": num(float(value.get("Maximum"))?),
        "Minimum": num(float(value.get("Minimum"))?),
    }))
}

/// Build physics3.json from a decoded CubismPhysicsController.
pub(super) fn from_controller(controller: &Value) -> Result<Value, String> {
    let rig = field(controller, "_rig")?;
    let sub_rigs = field(rig, "SubRigs")?
        .as_array()
        .ok_or("SubRigs is not an array")?;
    let mut settings = Vec::with_capacity(sub_rigs.len());
    let mut dictionary = Vec::with_capacity(sub_rigs.len());
    let (mut inputs_total, mut outputs_total, mut vertices_total) = (0usize, 0usize, 0usize);
    for (index, sub) in sub_rigs.iter().enumerate() {
        let id = format!("PhysicsSetting{}", index + 1);
        let mut inputs = Vec::new();
        for input in field(sub, "Input")?
            .as_array()
            .ok_or("Input is not an array")?
        {
            inputs.push(json!({
                "Source": {"Target": "Parameter", "Id": field(input, "SourceId")?.as_str().ok_or("SourceId is not a string")?},
                "Weight": num(float(input.get("Weight"))?),
                "Type": component_name(field(input, "SourceComponent")?)?,
                "Reflect": field(input, "IsInverted")?.as_bool().ok_or("IsInverted is not a bool")?,
            }));
        }
        let mut outputs = Vec::new();
        for output in field(sub, "Output")?
            .as_array()
            .ok_or("Output is not an array")?
        {
            let kind = component_name(field(output, "SourceComponent")?)?;
            let (sx, sy) = vec2(field(output, "TranslationScale")?)?;
            let scale = match kind {
                "X" => sx,
                "Y" => sy,
                _ => float(output.get("AngleScale"))?,
            };
            outputs.push(json!({
                "Destination": {"Target": "Parameter", "Id": field(output, "DestinationId")?.as_str().ok_or("DestinationId is not a string")?},
                "VertexIndex": field(output, "ParticleIndex")?.as_i64().ok_or("ParticleIndex is not an integer")?,
                "Scale": num(scale),
                "Weight": num(float(output.get("Weight"))?),
                "Type": kind,
                "Reflect": field(output, "IsInverted")?.as_bool().ok_or("IsInverted is not a bool")?,
            }));
        }
        let mut vertices = Vec::new();
        for particle in field(sub, "Particles")?
            .as_array()
            .ok_or("Particles is not an array")?
        {
            let (x, y) = vec2(field(particle, "InitialPosition")?)?;
            vertices.push(json!({
                "Position": {"X": num(x), "Y": num(y)},
                "Mobility": num(float(particle.get("Mobility"))?),
                "Delay": num(float(particle.get("Delay"))?),
                "Acceleration": num(float(particle.get("Acceleration"))?),
                "Radius": num(float(particle.get("Radius"))?),
            }));
        }
        let normalization = field(sub, "Normalization")?;
        inputs_total += inputs.len();
        outputs_total += outputs.len();
        vertices_total += vertices.len();
        settings.push(json!({
            "Id": id,
            "Input": inputs,
            "Output": outputs,
            "Vertices": vertices,
            "Normalization": {
                "Position": tuplet(field(normalization, "Position")?)?,
                "Angle": tuplet(field(normalization, "Angle")?)?,
            },
        }));
        dictionary.push(json!({"Id": format!("PhysicsSetting{}", index + 1), "Name": ""}));
    }
    let (gx, gy) = vec2(field(rig, "Gravity")?)?;
    let (wx, wy) = vec2(field(rig, "Wind")?)?;
    let mut meta = json!({
        "PhysicsSettingCount": settings.len(),
        "TotalInputCount": inputs_total,
        "TotalOutputCount": outputs_total,
        "VertexCount": vertices_total,
        "EffectiveForces": {"Gravity": {"X": num(gx), "Y": num(gy)}, "Wind": {"X": num(wx), "Y": num(wy)}},
        "PhysicsDictionary": dictionary,
    });
    if let Ok(fps) = float(rig.get("Fps"))
        && fps > 0.0
    {
        meta["Fps"] = num(fps);
    }
    Ok(json!({"Version": 3, "Meta": meta, "PhysicsSettings": settings}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r4(v: f32) -> Value {
        json!({"@r4": format!("{:08x}", v.to_bits())})
    }

    fn controller(component: i64) -> Value {
        json!({"_rig": {
            "SubRigs": [{
                "Input": [{"SourceId": "ParamAngleX", "ScaleOfTranslation": {"x": r4(1.0), "y": r4(1.0)},
                           "AngleScale": r4(1.0), "Weight": r4(60.0), "SourceComponent": component, "IsInverted": false}],
                "Output": [{"DestinationId": "ParamHair", "ParticleIndex": 1,
                            "TranslationScale": {"x": r4(0.0), "y": r4(0.0)}, "AngleScale": r4(1.5),
                            "Weight": r4(100.0), "SourceComponent": 2, "IsInverted": true}],
                "Particles": [{"InitialPosition": {"x": r4(0.0), "y": r4(0.0)}, "Mobility": r4(1.0),
                               "Delay": r4(1.0), "Acceleration": r4(1.0), "Radius": r4(0.0)},
                              {"InitialPosition": {"x": r4(0.0), "y": r4(3.0)}, "Mobility": r4(0.95),
                               "Delay": r4(0.9), "Acceleration": r4(1.5), "Radius": r4(3.0)}],
                "Normalization": {"Position": {"Maximum": r4(10.0), "Minimum": r4(-10.0), "Default": r4(0.0)},
                                  "Angle": {"Maximum": r4(10.0), "Minimum": r4(-10.0), "Default": r4(0.0)}}
            }],
            "Gravity": {"x": r4(0.0), "y": r4(-1.0)}, "Wind": {"x": r4(0.0), "y": r4(0.0)}, "Fps": r4(0.0)
        }})
    }

    #[test]
    fn validation_rig_maps_to_schema_valid_physics3() {
        let doc = from_controller(&controller(0)).unwrap();
        assert_eq!(
            super::super::model3::schema_check("physics3", &doc)["pass"],
            true,
            "{doc}"
        );
        let setting = &doc["PhysicsSettings"][0];
        assert_eq!(setting["Input"][0]["Type"], "X");
        assert_eq!(setting["Output"][0]["Scale"], json!(1.5));
        assert_eq!(setting["Output"][0]["Reflect"], true);
        assert_eq!(setting["Vertices"][1]["Mobility"], json!(0.95));
        assert!(doc["Meta"].get("Fps").is_none());
    }

    #[test]
    fn adversarial_unknown_component_refused() {
        assert!(from_controller(&controller(7)).is_err());
    }

    #[test]
    fn adversarial_missing_rig_and_bad_float_refused() {
        assert!(from_controller(&json!({})).is_err());
        let mut c = controller(0);
        c["_rig"]["Gravity"]["x"] = json!({"@r4": "zz"});
        assert!(from_controller(&c).is_err());
    }
}
