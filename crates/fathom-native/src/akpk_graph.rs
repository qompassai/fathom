//! Wwise AKPK event→sound graph census (`census_akpk_event_graph`).
//!
//! Rung 1 of the Wwise SFX chain (coverage gap G2): where
//! `census_akpk_container` inventories an AKPK package —
//! banks, sections, embedded-wem index entries, HIRC event
//! counts — this reader parses the HIRC object graph of
//! every bank into a queryable event→sound structure:
//! each Event, the Actions it names, each Action's class,
//! scope and target, and the wem file ids (with sizes and
//! locations) the playable targets ultimately resolve to.
//! Census + graph only: no wem or HCA payload is decoded,
//! played, or extracted; wem references are ids, sizes and
//! locations. vgmstream is the estate's named decode
//! oracle for rung 2.
//!
//! Bank layout support is BKHD version 135 — the only
//! version in the population of record (the Zenless Zone
//! Zero install: 113 packages, 94,052 banks, all BKHD
//! v135). A bank whose BKHD version differs is accounted
//! `unsupported_version`, never misparsed. The HIRC body
//! layouts (NodeBaseParams, AkBankSourceData, the action
//! parameter families, the music node family) were
//! validated against that population before this reader
//! was written: every graph-relevant object (types 2, 3,
//! 4, 5, 6, 7, 9, 10, 11, 12, 13) in all 94,052 banks
//! parses with exact byte consumption — 886,608 objects
//! walked, 57,336 events — reconciling exactly with the
//! D4 AKPK census of record. The bnnm/wwiser parser was
//! used as a format study reference only; this
//! implementation is original and is validated against
//! the population bytes, not against wwiser's output.
//!
//! Coverage discipline: every bank in the container's
//! bank table is accounted exactly once — `parsed`,
//! `unsupported_version`, or `failed` with a named reason
//! (the object type and id where a body parse fails).
//! References that leave the bank (an action target or a
//! child id with no object in this bank) are named
//! `external_refs`: cross-bank references are normal in
//! Wwise (shared Init banks, streamed media) and are not
//! failures. A wem reference always resolves to an id and
//! a size from the referencing sound's source data; its
//! location classifies where the bytes live — `embedded`
//! (the same bank's DIDX), `loose` or `external` (the
//! container's wem tables), or `not_in_container`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

use crate::akpk::{AKPK_MAGIC, align16, parse_file_table, parse_languages, u32_le};

type Result<T> = std::result::Result<T, FathomError>;

/// The BKHD bank version this reader's HIRC layouts are
/// validated against.
const SUPPORTED_BKHD_VERSION: u32 = 135;

/// Maximum node-expansion depth when resolving a play
/// target's object tree (cycle guard backstop; the
/// visited set is the primary guard).
const MAX_EXPANSION_DEPTH: usize = 64;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
        .with_target("wwise akpk event graph")
}

fn unsupported(message: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message).with_target("wwise akpk event graph")
}

/// A bounded little-endian cursor over one HIRC object
/// body. Every read is bounds-checked; a parse is only
/// accepted when the cursor ends exactly at the body end.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], start: usize, end: usize) -> Self {
        Cursor { bytes, pos: start, end }
    }
    fn need(&self, count: usize) -> std::result::Result<(), String> {
        if self.pos.saturating_add(count) > self.end {
            return Err(format!(
                "overrun: need {count} bytes at {} of {}",
                self.pos, self.end
            ));
        }
        Ok(())
    }
    fn u8(&mut self) -> std::result::Result<u8, String> {
        self.need(1)?;
        let value = self.bytes[self.pos];
        self.pos += 1;
        Ok(value)
    }
    fn u16(&mut self) -> std::result::Result<u16, String> {
        self.need(2)?;
        let value = u16::from_le_bytes([self.bytes[self.pos], self.bytes[self.pos + 1]]);
        self.pos += 2;
        Ok(value)
    }
    fn s16(&mut self) -> std::result::Result<i16, String> {
        Ok(self.u16()? as i16)
    }
    fn u32(&mut self) -> std::result::Result<u32, String> {
        self.need(4)?;
        let value = u32::from_le_bytes([
            self.bytes[self.pos],
            self.bytes[self.pos + 1],
            self.bytes[self.pos + 2],
            self.bytes[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(value)
    }
    fn s32(&mut self) -> std::result::Result<i32, String> {
        Ok(self.u32()? as i32)
    }
    fn f32(&mut self) -> std::result::Result<f32, String> {
        Ok(f32::from_bits(self.u32()?))
    }
    fn d64(&mut self) -> std::result::Result<f64, String> {
        self.need(8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&self.bytes[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(f64::from_le_bytes(buf))
    }
    /// Wwise variable-length integer: 7 bits per byte,
    /// high bit continues, most-significant group first.
    fn var(&mut self) -> std::result::Result<u64, String> {
        let mut byte = self.u8()?;
        let mut value = (byte & 0x7F) as u64;
        let mut rounds = 0;
        while byte & 0x80 != 0 {
            byte = self.u8()?;
            value = (value << 7) | (byte & 0x7F) as u64;
            rounds += 1;
            if rounds >= 10 {
                return Err("varint exceeds 10 bytes".to_string());
            }
        }
        Ok(value)
    }
    fn skip(&mut self, count: usize) -> std::result::Result<(), String> {
        self.need(count)?;
        self.pos += count;
        Ok(())
    }
    fn exact(&self) -> bool {
        self.pos == self.end
    }
    fn consumed(&self) -> usize {
        self.pos
    }
}

// ---------------------------------------------------------------------------
// Shared HIRC body fragments (BKHD v135 layouts).
// ---------------------------------------------------------------------------

fn parse_prop_bundle(cursor: &mut Cursor) -> std::result::Result<(), String> {
    let count = cursor.u8()?;
    for _ in 0..count {
        cursor.u8()?;
    }
    for _ in 0..count {
        cursor.u32()?;
    }
    Ok(())
}

fn parse_prop_bundle_ranged(cursor: &mut Cursor) -> std::result::Result<(), String> {
    let count = cursor.u8()?;
    for _ in 0..count {
        cursor.u8()?;
    }
    for _ in 0..count {
        cursor.u32()?;
        cursor.u32()?;
    }
    Ok(())
}

fn parse_rtpc_graph(cursor: &mut Cursor, point_count: u32) -> std::result::Result<(), String> {
    for _ in 0..point_count {
        cursor.f32()?;
        cursor.f32()?;
        cursor.u32()?;
    }
    Ok(())
}

fn parse_initial_rtpc(cursor: &mut Cursor) -> std::result::Result<(), String> {
    let count = cursor.u16()?;
    for _ in 0..count {
        cursor.u32()?; // RTPC id
        cursor.u8()?; // rtpc type
        cursor.u8()?; // rtpc accum
        cursor.var()?; // param id
        cursor.u32()?; // curve id
        cursor.u8()?; // scaling
        let points = cursor.u16()?;
        parse_rtpc_graph(cursor, points as u32)?;
    }
    Ok(())
}

fn parse_state_chunk(cursor: &mut Cursor) -> std::result::Result<(), String> {
    let prop_count = cursor.var()?;
    for _ in 0..prop_count {
        cursor.var()?; // property id
        cursor.u8()?; // accum type
        cursor.u8()?; // inDb
    }
    let group_count = cursor.var()?;
    for _ in 0..group_count {
        cursor.u32()?; // state group id
        cursor.u8()?; // state sync type
        let state_count = cursor.var()?;
        for _ in 0..state_count {
            cursor.u32()?; // state id
            cursor.u32()?; // state instance id
        }
    }
    Ok(())
}

fn parse_positioning(cursor: &mut Cursor) -> std::result::Result<(), String> {
    let bits = cursor.u8()?;
    let has_positioning = bits & 1 != 0;
    let has_3d = bits & 2 != 0;
    if has_positioning && has_3d {
        cursor.u8()?; // 3D bits
        let position_type = (bits >> 5) & 3;
        if position_type != 0 {
            cursor.u8()?; // path mode
            cursor.s32()?; // transition time
            let vertex_count = cursor.u32()?;
            for _ in 0..vertex_count {
                cursor.f32()?;
                cursor.f32()?;
                cursor.f32()?;
                cursor.s32()?;
            }
            let item_count = cursor.u32()?;
            for _ in 0..item_count {
                cursor.u32()?;
                cursor.u32()?;
            }
            for _ in 0..item_count {
                cursor.f32()?;
                cursor.f32()?;
                cursor.f32()?;
            }
        }
    }
    Ok(())
}

/// NodeBaseParams, returning the direct parent id.
fn parse_node_base(cursor: &mut Cursor) -> std::result::Result<u32, String> {
    // NodeInitialFxParams.
    cursor.u8()?; // bIsOverrideParentFX
    let fx_count = cursor.u8()?;
    if fx_count > 0 {
        cursor.u8()?; // bitsFXBypass
        for _ in 0..fx_count {
            cursor.u8()?; // fx index
            cursor.u32()?; // fx id
            cursor.u8()?; // bIsShareSet
            cursor.u8()?; // bIsRendered
        }
    }
    cursor.u8()?; // bOverrideAttachmentParams
    cursor.u32()?; // OverrideBusId
    let parent = cursor.u32()?; // DirectParentID
    cursor.u8()?; // priority bit vector
    parse_prop_bundle(cursor)?;
    parse_prop_bundle_ranged(cursor)?;
    parse_positioning(cursor)?;
    // AuxParams: the reflections aux bus id is stored for
    // every node at v135 (validated against the
    // population: exact consumption holds with it read
    // unconditionally).
    let aux_bits = cursor.u8()?;
    if aux_bits & 8 != 0 {
        for _ in 0..4 {
            cursor.u32()?;
        }
    }
    cursor.u32()?; // reflectionsAuxBus
    // AdvSettingsParams.
    cursor.u8()?;
    cursor.u8()?;
    cursor.u16()?;
    cursor.u8()?;
    cursor.u8()?;
    parse_state_chunk(cursor)?;
    parse_initial_rtpc(cursor)?;
    Ok(parent)
}

fn parse_children(cursor: &mut Cursor) -> std::result::Result<Vec<u32>, String> {
    let count = cursor.u32()?;
    let mut children = Vec::new();
    for _ in 0..count {
        children.push(cursor.u32()?);
    }
    Ok(children)
}

/// AkBankSourceData: returns (source id, in-memory size).
fn parse_source_data(cursor: &mut Cursor) -> std::result::Result<(u32, u32), String> {
    let plugin_id = cursor.u32()?;
    cursor.u8()?; // stream type
    let source_id = cursor.u32()?;
    let size = cursor.u32()?;
    cursor.u8()?; // source bits
    if plugin_id & 0x0F == 2 {
        // Source-plugin parameter block: a u32 size and
        // that many payload bytes.
        let param_size = cursor.u32()?;
        cursor.skip(param_size as usize)?;
    }
    Ok((source_id, size))
}

fn parse_except_params(cursor: &mut Cursor) -> std::result::Result<(), String> {
    let count = cursor.var()?;
    for _ in 0..count {
        cursor.u32()?;
        cursor.u8()?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HIRC object model. Only graph-relevant payload is kept;
// walk-only types are counted, never body-parsed.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ActionData {
    action_type: u16,
    action_class: &'static str,
    scope: u8,
    target: u32,
    is_bus: bool,
    bank_id: Option<u32>,
    state_group_id: Option<u32>,
    state_id: Option<u32>,
    switch_group_id: Option<u32>,
    switch_id: Option<u32>,
}

#[derive(Clone, Debug)]
enum ObjData {
    Sound {
        source_id: u32,
        source_size: u32,
        parent: u32,
    },
    Action(ActionData),
    Event {
        action_ids: Vec<u32>,
    },
    RanSeq {
        parent: u32,
        children: Vec<u32>,
        playlist: Vec<u32>,
    },
    Switch {
        parent: u32,
        children: Vec<u32>,
        switch_items: Vec<u32>,
    },
    Mixer {
        parent: u32,
        children: Vec<u32>,
    },
    Layer {
        parent: u32,
        children: Vec<u32>,
        assoc_children: Vec<u32>,
    },
    MusicSegment {
        parent: u32,
        children: Vec<u32>,
    },
    MusicTrack {
        parent: u32,
        sources: Vec<(u32, u32)>,
    },
    MusicSwitch {
        parent: u32,
        children: Vec<u32>,
        tree_leaves: Vec<u32>,
    },
    MusicRanSeq {
        parent: u32,
        children: Vec<u32>,
        playlist_segments: Vec<u32>,
    },
    WalkOnly,
}

#[derive(Clone, Debug)]
struct HircObject {
    object_type: u8,
    data: ObjData,
}

/// HIRC object type names for BKHD v135 (the v128+
/// numbering).
fn hirc_type_name(object_type: u8) -> &'static str {
    match object_type {
        1 => "state",
        2 => "sound",
        3 => "action",
        4 => "event",
        5 => "random_sequence_container",
        6 => "switch_container",
        7 => "actor_mixer",
        8 => "audio_bus",
        9 => "layer_container",
        10 => "music_segment",
        11 => "music_track",
        12 => "music_switch_container",
        13 => "music_random_sequence_container",
        14 => "attenuation",
        16 => "fx_share_set",
        17 => "fx_custom",
        18 => "aux_bus",
        19 => "lfo",
        20 => "envelope",
        21 => "audio_device",
        22 => "time_mod",
        _ => "unknown",
    }
}

fn parse_event_body(cursor: &mut Cursor) -> std::result::Result<ObjData, String> {
    let count = cursor.var()?;
    let mut action_ids = Vec::new();
    for _ in 0..count {
        action_ids.push(cursor.u32()?);
    }
    Ok(ObjData::Event { action_ids })
}

/// The v135 action class of an EventAction's type word:
/// the high byte selects the class, the low byte is the
/// scope.
fn action_class_of(action_type: u16) -> Option<&'static str> {
    Some(match action_type & 0xFF00 {
        0x0100 => "stop",
        0x0200 => "pause",
        0x0300 => "resume",
        0x0400 => "play",
        0x0500 => "play_and_continue",
        0x0600 | 0x0700 => "mute",
        0x0800 | 0x0900 | 0x0A00 | 0x0B00 | 0x0C00 | 0x0D00 | 0x0E00 | 0x0F00 | 0x2000
        | 0x3000 => "set_property",
        0x1000 | 0x1100 => "use_state",
        0x1200 => "set_state",
        0x1300 | 0x1400 => "set_game_parameter",
        0x1500 | 0x1600 | 0x1700 => "event",
        0x1900 => "set_switch",
        0x1A00 | 0x1B00 | 0x3300 | 0x3400 | 0x3500 | 0x3600 | 0x3700 => "bypass_fx",
        0x1C00 => "break",
        0x1D00 => "trigger",
        0x1E00 => "seek",
        0x1F00 => "release",
        0x2100 => "play_event",
        0x2200 => "reset_playlist",
        0x2300 => "play_event_unknown",
        0x3100 | 0x3200 => "set_fx",
        _ => return None,
    })
}

fn parse_action_body(cursor: &mut Cursor) -> std::result::Result<ObjData, String> {
    let action_type = cursor.u16()?;
    let action_class = action_class_of(action_type)
        .ok_or_else(|| format!("unknown action type {:#06x}", action_type & 0xFF00))?;
    let scope = (action_type & 0xFF) as u8;
    let target = cursor.u32()?;
    let is_bus = cursor.u8()? & 1 != 0;
    parse_prop_bundle(cursor)?;
    parse_prop_bundle_ranged(cursor)?;
    let mut data = ActionData {
        action_type,
        action_class,
        scope,
        target,
        is_bus,
        bank_id: None,
        state_group_id: None,
        state_id: None,
        switch_group_id: None,
        switch_id: None,
    };
    match action_class {
        "play" | "play_and_continue" | "play_event_unknown" => {
            cursor.u8()?; // fade-curve bit vector
            data.bank_id = Some(cursor.u32()?);
        }
        "play_event" | "use_state" | "event" | "break" | "trigger" | "release" => {}
        "stop" => {
            cursor.u8()?; // fade-curve bit vector
            cursor.u8()?; // stop-specific bit vector
            parse_except_params(cursor)?;
        }
        "pause" | "resume" => {
            cursor.u8()?; // fade-curve bit vector
            cursor.u8()?; // class-specific bit vector
            parse_except_params(cursor)?;
        }
        "reset_playlist" => {
            cursor.u8()?; // fade-curve bit vector
            parse_except_params(cursor)?;
        }
        "mute" => {
            cursor.u8()?; // fade-curve bit vector
            parse_except_params(cursor)?;
        }
        "set_property" => {
            cursor.u8()?; // fade-curve bit vector
            cursor.u8()?; // value meaning
            cursor.f32()?;
            cursor.f32()?;
            cursor.f32()?;
            parse_except_params(cursor)?;
        }
        "set_game_parameter" => {
            cursor.u8()?; // fade-curve bit vector
            cursor.u8()?; // bypass transition
            cursor.u8()?; // value meaning
            cursor.f32()?;
            cursor.f32()?;
            cursor.f32()?;
            parse_except_params(cursor)?;
        }
        "set_state" => {
            data.state_group_id = Some(cursor.u32()?);
            data.state_id = Some(cursor.u32()?);
        }
        "set_switch" => {
            data.switch_group_id = Some(cursor.u32()?);
            data.switch_id = Some(cursor.u32()?);
        }
        "bypass_fx" => {
            cursor.u8()?; // bIsBypass
            cursor.u8()?; // target mask
            parse_except_params(cursor)?;
        }
        "seek" => {
            cursor.u8()?; // seek-relative flag
            cursor.f32()?;
            cursor.f32()?;
            cursor.f32()?;
            cursor.u8()?; // snap-to-marker flag
            parse_except_params(cursor)?;
        }
        "set_fx" => {
            cursor.u8()?; // bIsAudioDeviceElement
            cursor.u8()?; // slot index
            cursor.u32()?; // fx id
            cursor.u8()?; // bIsShared
            parse_except_params(cursor)?;
        }
        _ => return Err(format!("unhandled action class {action_class}")),
    }
    Ok(ObjData::Action(data))
}

fn parse_sound_body(cursor: &mut Cursor) -> std::result::Result<ObjData, String> {
    let (source_id, source_size) = parse_source_data(cursor)?;
    let parent = parse_node_base(cursor)?;
    Ok(ObjData::Sound { source_id, source_size, parent })
}

fn parse_ranseq_body(cursor: &mut Cursor) -> std::result::Result<ObjData, String> {
    let parent = parse_node_base(cursor)?;
    cursor.u16()?; // loop count
    cursor.u16()?; // loop mod min
    cursor.u16()?; // loop mod max
    cursor.f32()?; // transition time
    cursor.f32()?;
    cursor.f32()?;
    cursor.u16()?; // avoid-repeat count
    cursor.u8()?; // transition mode
    cursor.u8()?; // random mode
    cursor.u8()?; // mode
    cursor.u8()?; // bit vector
    let children = parse_children(cursor)?;
    let playlist_count = cursor.u16()?;
    let mut playlist = Vec::new();
    for _ in 0..playlist_count {
        playlist.push(cursor.u32()?);
        cursor.s32()?; // weight
    }
    Ok(ObjData::RanSeq { parent, children, playlist })
}

fn parse_switch_body(cursor: &mut Cursor) -> std::result::Result<ObjData, String> {
    let parent = parse_node_base(cursor)?;
    cursor.u8()?; // group type
    cursor.u32()?; // group id
    cursor.u32()?; // default switch
    cursor.u8()?; // continuous validation
    let children = parse_children(cursor)?;
    let group_count = cursor.u32()?;
    let mut switch_items = Vec::new();
    for _ in 0..group_count {
        cursor.u32()?; // switch id
        let item_count = cursor.u32()?;
        for _ in 0..item_count {
            switch_items.push(cursor.u32()?);
        }
    }
    let param_count = cursor.u32()?;
    for _ in 0..param_count {
        cursor.u32()?; // node id
        cursor.u8()?;
        cursor.u8()?;
        cursor.s32()?; // fade out
        cursor.s32()?; // fade in
    }
    Ok(ObjData::Switch { parent, children, switch_items })
}

fn parse_mixer_body(cursor: &mut Cursor) -> std::result::Result<ObjData, String> {
    let parent = parse_node_base(cursor)?;
    let children = parse_children(cursor)?;
    Ok(ObjData::Mixer { parent, children })
}

fn parse_layer_body(cursor: &mut Cursor) -> std::result::Result<ObjData, String> {
    let parent = parse_node_base(cursor)?;
    let children = parse_children(cursor)?;
    let layer_count = cursor.u32()?;
    let mut assoc_children = Vec::new();
    for _ in 0..layer_count {
        cursor.u32()?; // layer id
        parse_initial_rtpc(cursor)?;
        cursor.u32()?; // rtpc id
        cursor.u8()?; // rtpc type
        let assoc_count = cursor.u32()?;
        for _ in 0..assoc_count {
            assoc_children.push(cursor.u32()?);
            let curve_points = cursor.u32()?;
            parse_rtpc_graph(cursor, curve_points)?;
        }
    }
    cursor.u8()?; // continuous validation
    Ok(ObjData::Layer { parent, children, assoc_children })
}

/// MusicNodeParams shared by the music family: returns
/// (parent, children).
fn parse_music_node_params(
    cursor: &mut Cursor,
) -> std::result::Result<(u32, Vec<u32>), String> {
    cursor.u8()?; // flags
    let parent = parse_node_base(cursor)?;
    let children = parse_children(cursor)?;
    cursor.d64()?; // grid period
    cursor.d64()?; // grid offset
    cursor.f32()?; // tempo
    cursor.u8()?; // time signature beats/bar
    cursor.u8()?; // time signature beat value
    cursor.u8()?; // meter info flag
    let stinger_count = cursor.u32()?;
    for _ in 0..stinger_count {
        cursor.u32()?; // trigger id
        cursor.u32()?; // segment id
        cursor.u32()?; // sync play at
        cursor.u32()?; // cue filter hash
        cursor.s32()?; // don't-repeat time
        cursor.u32()?; // segment look-ahead
    }
    Ok((parent, children))
}

fn parse_music_segment_body(cursor: &mut Cursor) -> std::result::Result<ObjData, String> {
    let (parent, children) = parse_music_node_params(cursor)?;
    cursor.d64()?; // duration
    let marker_count = cursor.u32()?;
    for _ in 0..marker_count {
        cursor.u32()?; // marker id
        cursor.d64()?; // position
        let name_size = cursor.u32()?;
        cursor.skip(name_size as usize)?;
    }
    Ok(ObjData::MusicSegment { parent, children })
}

fn parse_music_track_body(cursor: &mut Cursor) -> std::result::Result<ObjData, String> {
    cursor.u8()?; // flags
    let source_count = cursor.u32()?;
    let mut sources = Vec::new();
    for _ in 0..source_count {
        sources.push(parse_source_data(cursor)?);
    }
    let playlist_count = cursor.u32()?;
    if playlist_count > 0 {
        for _ in 0..playlist_count {
            cursor.u32()?; // track id
            cursor.u32()?; // source id
            cursor.u32()?; // event id
            cursor.d64()?; // play at
            cursor.d64()?; // begin trim offset
            cursor.d64()?; // end trim offset
            cursor.d64()?; // source duration
        }
        cursor.u32()?; // sub-track count
    }
    let automation_count = cursor.u32()?;
    for _ in 0..automation_count {
        cursor.u32()?; // clip index
        cursor.u32()?; // automation type
        let point_count = cursor.u32()?;
        parse_rtpc_graph(cursor, point_count)?;
    }
    let parent = parse_node_base(cursor)?;
    let track_type = cursor.u8()?;
    if track_type == 3 {
        // Switch track: switch params then transition
        // params.
        cursor.u8()?; // group type
        cursor.u32()?; // group id
        cursor.u32()?; // default switch
        let assoc_count = cursor.u32()?;
        for _ in 0..assoc_count {
            cursor.u32()?;
        }
        cursor.s32()?;
        cursor.u32()?;
        cursor.s32()?;
        cursor.u32()?;
        cursor.u32()?;
        cursor.s32()?;
        cursor.u32()?;
        cursor.s32()?;
    }
    cursor.s32()?; // look-ahead time
    Ok(ObjData::MusicTrack { parent, sources })
}

/// MusicTransNodeParams' transition rules (shared by
/// music switch and music random/sequence containers).
fn parse_trans_rules(cursor: &mut Cursor) -> std::result::Result<(), String> {
    let rule_count = cursor.u32()?;
    for _ in 0..rule_count {
        let src_count = cursor.u32()?;
        for _ in 0..src_count {
            cursor.u32()?;
        }
        let dst_count = cursor.u32()?;
        for _ in 0..dst_count {
            cursor.u32()?;
        }
        // Source rule.
        cursor.s32()?;
        cursor.u32()?;
        cursor.s32()?;
        cursor.u32()?;
        cursor.u32()?; // cue filter hash
        cursor.u8()?; // play post-exit
        // Destination rule.
        cursor.s32()?;
        cursor.u32()?;
        cursor.s32()?;
        cursor.u32()?; // cue filter hash
        cursor.u32()?; // jump-to id
        cursor.u16()?; // jump-to type
        cursor.u16()?; // entry type
        cursor.u8()?; // play pre-entry
        cursor.u8()?; // destination matches source cue name
        let alloc_flag = cursor.u8()?;
        if alloc_flag != 0 {
            // AkMusicTransitionObject.
            cursor.u32()?; // segment id
            cursor.s32()?;
            cursor.u32()?;
            cursor.s32()?; // fade in
            cursor.s32()?;
            cursor.u32()?;
            cursor.s32()?; // fade out
            cursor.u8()?; // play pre-entry
            cursor.u8()?; // play post-exit
        }
    }
    Ok(())
}

fn parse_music_switch_body(cursor: &mut Cursor) -> std::result::Result<ObjData, String> {
    let (parent, children) = parse_music_node_params(cursor)?;
    parse_trans_rules(cursor)?;
    cursor.u8()?; // continue playback
    let depth = cursor.u32()?;
    for _ in 0..depth {
        cursor.u32()?; // argument group
    }
    for _ in 0..depth {
        cursor.u8()?; // argument group type
    }
    let tree_size = cursor.u32()?;
    cursor.u8()?; // mode
    // The decision tree is a flat pre-order array of
    // 12-byte nodes. A node whose (index, count) word
    // cannot address inside the tree is a leaf carrying
    // an audio node id (the wwiser study heuristic,
    // validated by the population's exact consumption).
    if tree_size % 12 != 0 {
        return Err(format!(
            "music switch decision tree size {tree_size} is not a multiple of 12"
        ));
    }
    let node_total = tree_size / 12;
    let tree_start = cursor.pos;
    let mut tree_leaves = Vec::new();
    for _ in 0..node_total {
        cursor.u32()?; // key
        let word = cursor.u32()?;
        let index = (word & 0xFFFF) as u32;
        let count = ((word >> 16) & 0xFFFF) as u32;
        if index > node_total || count > node_total {
            tree_leaves.push(word);
        }
        cursor.u16()?; // weight
        cursor.u16()?; // probability
    }
    if cursor.pos != tree_start + tree_size as usize {
        return Err("music switch decision tree consumption mismatch".to_string());
    }
    Ok(ObjData::MusicSwitch { parent, children, tree_leaves })
}

fn parse_music_ranseq_body(cursor: &mut Cursor) -> std::result::Result<ObjData, String> {
    let (parent, children) = parse_music_node_params(cursor)?;
    parse_trans_rules(cursor)?;
    // The playlist item count is the TOTAL node count of
    // the pre-order playlist tree, not the root count:
    // items are stored flat in pre-order, each declaring
    // its child count.
    let item_total = cursor.u32()?;
    let mut items: Vec<(u32, u32)> = Vec::new();
    for _ in 0..item_total {
        let segment_id = cursor.u32()?;
        cursor.u32()?; // playlist item id
        let child_count = cursor.u32()?;
        cursor.u32()?; // ran/seq type
        cursor.s16()?; // loop
        cursor.s16()?; // loop min
        cursor.s16()?; // loop max
        cursor.u32()?; // weight
        cursor.u16()?; // avoid-repeat count
        cursor.u8()?; // using weight
        cursor.u8()?; // shuffle
        items.push((segment_id, child_count));
    }
    // Validate the pre-order forest arithmetic.
    fn subtree_end(items: &[(u32, u32)], at: usize) -> std::result::Result<usize, String> {
        let mut next = at + 1;
        for _ in 0..items[at].1 {
            if next >= items.len() {
                return Err("music playlist tree overruns its item list".to_string());
            }
            next = subtree_end(items, next)?;
        }
        Ok(next)
    }
    let mut at = 0;
    while at < items.len() {
        at = subtree_end(&items, at)?;
    }
    Ok(ObjData::MusicRanSeq {
        parent,
        children,
        playlist_segments: items.iter().map(|(segment, _)| *segment).collect(),
    })
}

/// Parse one graph-relevant object body; `WalkOnly` for
/// types the graph does not interpret.
fn parse_object_body(
    object_type: u8,
    cursor: &mut Cursor,
) -> std::result::Result<ObjData, String> {
    match object_type {
        2 => parse_sound_body(cursor),
        3 => parse_action_body(cursor),
        4 => parse_event_body(cursor),
        5 => parse_ranseq_body(cursor),
        6 => parse_switch_body(cursor),
        7 => parse_mixer_body(cursor),
        9 => parse_layer_body(cursor),
        10 => parse_music_segment_body(cursor),
        11 => parse_music_track_body(cursor),
        12 => parse_music_switch_body(cursor),
        13 => parse_music_ranseq_body(cursor),
        _ => Ok(ObjData::WalkOnly),
    }
}

fn is_graph_type(object_type: u8) -> bool {
    matches!(object_type, 2 | 3 | 4 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 13)
}

// ---------------------------------------------------------------------------
// Bank graph parse.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BankStatus {
    Parsed,
    UnsupportedVersion,
    Failed,
}

impl BankStatus {
    fn as_str(&self) -> &'static str {
        match self {
            BankStatus::Parsed => "parsed",
            BankStatus::UnsupportedVersion => "unsupported_version",
            BankStatus::Failed => "failed",
        }
    }
}

struct BankGraph {
    status: BankStatus,
    failure_reason: Option<String>,
    bkhd_version: Option<u32>,
    hirc_object_count: u32,
    object_type_counts: BTreeMap<u8, usize>,
    objects: HashMap<u32, HircObject>,
    didx: HashMap<u32, u32>,
    duplicate_object_ids: usize,
}

/// Parse an STID chunk body into (bank id, name) pairs.
/// STID at v135: u32 string type, u32 entry count, then
/// per entry a u32 bank id, a u8 name length and the
/// name bytes. This is a bank-id→bank-name table; HIRC
/// object names are not stored in banks.
fn parse_stid(bytes: &[u8], body: usize, size: usize) -> std::result::Result<Vec<(u32, String)>, String> {
    let mut cursor = Cursor::new(bytes, body, body + size);
    cursor.u32()?; // string type
    let count = cursor.u32()?;
    let mut entries = Vec::new();
    for _ in 0..count {
        let bank_id = cursor.u32()?;
        let name_len = cursor.u8()? as usize;
        cursor.need(name_len)?;
        let name = String::from_utf8_lossy(&bytes[cursor.pos..cursor.pos + name_len]).into_owned();
        cursor.skip(name_len)?;
        entries.push((bank_id, name));
    }
    if !cursor.exact() {
        return Err(format!(
            "STID chunk: consumed {} of {size} bytes",
            cursor.consumed() - body
        ));
    }
    Ok(entries)
}

/// Walk one bank: chunk inventory, BKHD version, DIDX,
/// STID, and — for supported versions — the full HIRC
/// object graph with exact-consumption body parses.
fn parse_bank_graph(
    bytes: &[u8],
    bank_offset: usize,
    bank_size: usize,
    bank_index: usize,
    bank_names: &mut BTreeMap<u32, String>,
    notes: &mut Vec<String>,
) -> BankGraph {
    let mut graph = BankGraph {
        status: BankStatus::Failed,
        failure_reason: None,
        bkhd_version: None,
        hirc_object_count: 0,
        object_type_counts: BTreeMap::new(),
        objects: HashMap::new(),
        didx: HashMap::new(),
        duplicate_object_ids: 0,
    };
    let fail = |graph: &mut BankGraph, reason: String| {
        graph.status = BankStatus::Failed;
        graph.failure_reason = Some(reason);
    };
    let bank_end = bank_offset + bank_size;
    let mut hirc_range: Option<(usize, usize)> = None;
    let mut pos = bank_offset;
    let mut chunk_walk_clean = true;
    while pos + 8 <= bank_end {
        let tag_bytes = &bytes[pos..pos + 4];
        if !tag_bytes.iter().all(|byte| (32..127).contains(byte)) {
            fail(
                &mut graph,
                format!("bank {bank_index}: chunk walk stopped at {pos} on a non-tag word"),
            );
            chunk_walk_clean = false;
            break;
        }
        let tag = String::from_utf8_lossy(tag_bytes).into_owned();
        let Some(chunk_size) = u32_le(bytes, pos + 4) else {
            fail(&mut graph, format!("bank {bank_index}: chunk size out of bounds at {pos}"));
            chunk_walk_clean = false;
            break;
        };
        let body = pos + 8;
        if body.saturating_add(chunk_size as usize) > bank_end {
            fail(
                &mut graph,
                format!(
                    "bank {bank_index}: chunk {tag} at {pos} declares {chunk_size} bytes, past the bank's table size"
                ),
            );
            chunk_walk_clean = false;
            break;
        }
        match tag.as_str() {
            "BKHD" => {
                graph.bkhd_version = u32_le(bytes, body);
            }
            "DIDX" => {
                for index in 0..(chunk_size / 12) as usize {
                    let at = body + index * 12;
                    if let (Some(id), Some(size)) =
                        (u32_le(bytes, at), u32_le(bytes, at + 8))
                    {
                        graph.didx.insert(id, size);
                    }
                }
            }
            "HIRC" => {
                hirc_range = Some((body, chunk_size as usize));
            }
            "STID" => match parse_stid(bytes, body, chunk_size as usize) {
                Ok(entries) => {
                    for (bank_id, name) in entries {
                        if let Some(existing) = bank_names.get(&bank_id) {
                            if *existing != name {
                                notes.push(format!(
                                    "STID maps bank id {bank_id} to both {existing:?} and {name:?}; the first mapping is kept"
                                ));
                                continue;
                            }
                        }
                        bank_names.insert(bank_id, name);
                    }
                }
                Err(reason) => {
                    notes.push(format!("bank {bank_index}: STID not parsed: {reason}"));
                }
            },
            _ => {}
        }
        pos += 8 + chunk_size as usize;
    }
    if !chunk_walk_clean {
        return graph;
    }
    if pos != bank_end {
        fail(
            &mut graph,
            format!(
                "bank {bank_index}: chunk walk ended at {pos}, bank ends at {bank_end}"
            ),
        );
        return graph;
    }
    let Some(version) = graph.bkhd_version else {
        fail(&mut graph, format!("bank {bank_index}: no BKHD chunk"));
        return graph;
    };
    if version != SUPPORTED_BKHD_VERSION {
        graph.status = BankStatus::UnsupportedVersion;
        graph.failure_reason = Some(format!(
            "BKHD version {version}; this reader's HIRC layouts are validated for {SUPPORTED_BKHD_VERSION}"
        ));
        // The object walk itself is version-independent:
        // count objects by type for the ledger.
        if let Some((body, size)) = hirc_range {
            walk_hirc_counts(bytes, body, size, &mut graph);
        }
        return graph;
    }
    let Some((body, size)) = hirc_range else {
        // A bank with no HIRC (a media-only bank) is a
        // complete, empty graph.
        graph.status = BankStatus::Parsed;
        return graph;
    };
    let Some(object_count) = u32_le(bytes, body) else {
        fail(&mut graph, format!("bank {bank_index}: HIRC count word out of bounds"));
        return graph;
    };
    graph.hirc_object_count = object_count;
    let hirc_end = body + size;
    let mut object_at = body + 4;
    for _ in 0..object_count {
        let Some(object_type) = bytes.get(object_at).copied() else {
            fail(&mut graph, format!("bank {bank_index}: HIRC object header out of bounds at {object_at}"));
            return graph;
        };
        let Some(object_size) = u32_le(bytes, object_at + 1) else {
            fail(&mut graph, format!("bank {bank_index}: HIRC object size out of bounds at {object_at}"));
            return graph;
        };
        let Some(object_id) = u32_le(bytes, object_at + 5) else {
            fail(&mut graph, format!("bank {bank_index}: HIRC object id out of bounds at {object_at}"));
            return graph;
        };
        let body_start = object_at + 9;
        let body_end = object_at + 5 + object_size as usize;
        if body_end > hirc_end || object_size < 4 {
            fail(
                &mut graph,
                format!(
                    "bank {bank_index}: HIRC object {object_id} (type {object_type}) declares {object_size} bytes, past the HIRC chunk"
                ),
            );
            return graph;
        }
        *graph.object_type_counts.entry(object_type).or_default() += 1;
        if is_graph_type(object_type) {
            let mut cursor = Cursor::new(bytes, body_start, body_end);
            match parse_object_body(object_type, &mut cursor) {
                Ok(data) => {
                    if !cursor.exact() {
                        fail(
                            &mut graph,
                            format!(
                                "bank {bank_index}: HIRC object {object_id} (type {object_type}, {}) consumed {} of {} body bytes",
                                hirc_type_name(object_type),
                                cursor.consumed() - body_start,
                                object_size - 4
                            ),
                        );
                        return graph;
                    }
                    if graph
                        .objects
                        .insert(object_id, HircObject { object_type, data })
                        .is_some()
                    {
                        graph.duplicate_object_ids += 1;
                    }
                }
                Err(reason) => {
                    fail(
                        &mut graph,
                        format!(
                            "bank {bank_index}: HIRC object {object_id} (type {object_type}, {}) body parse failed: {reason}",
                            hirc_type_name(object_type)
                        ),
                    );
                    return graph;
                }
            }
        } else if graph
            .objects
            .insert(
                object_id,
                HircObject { object_type, data: ObjData::WalkOnly },
            )
            .is_some()
        {
            graph.duplicate_object_ids += 1;
        }
        object_at = body_end;
    }
    if object_at != hirc_end {
        fail(
            &mut graph,
            format!(
                "bank {bank_index}: HIRC object walk ended at {object_at}, HIRC chunk ends at {hirc_end}"
            ),
        );
        return graph;
    }
    graph.status = BankStatus::Parsed;
    graph
}

/// Count HIRC objects by type without body parsing (the
/// ledger walk for unsupported-version banks).
fn walk_hirc_counts(bytes: &[u8], body: usize, size: usize, graph: &mut BankGraph) {
    let Some(object_count) = u32_le(bytes, body) else {
        return;
    };
    graph.hirc_object_count = object_count;
    let hirc_end = body + size;
    let mut object_at = body + 4;
    for _ in 0..object_count {
        let Some(object_type) = bytes.get(object_at).copied() else {
            return;
        };
        let Some(object_size) = u32_le(bytes, object_at + 1) else {
            return;
        };
        *graph.object_type_counts.entry(object_type).or_default() += 1;
        object_at += 5 + object_size as usize;
        if object_at > hirc_end {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Event→sound resolution.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Expansion {
    wem_refs: Vec<Value>,
    wem_keys: HashSet<(u32, u32)>,
    external_refs: BTreeSet<u32>,
    cycle_refs: BTreeSet<u32>,
}

impl Expansion {
    fn add_wem(&mut self, source_id: u32, source_size: u32, location: &str) {
        if self.wem_keys.insert((source_id, source_size)) {
            self.wem_refs.push(json!({
                "location": location,
                "size": source_size,
                "source_id": source_id,
            }));
        }
    }
}

/// Where a wem's bytes live, from the referencing bank's
/// DIDX and the container's wem tables.
fn wem_location(
    bank: &BankGraph,
    source_id: u32,
    loose_wems: &HashMap<u32, u32>,
    external_wems: &HashMap<u32, u32>,
) -> &'static str {
    if bank.didx.contains_key(&source_id) {
        "embedded"
    } else if loose_wems.contains_key(&source_id) {
        "loose"
    } else if external_wems.contains_key(&source_id) {
        "external"
    } else {
        "not_in_container"
    }
}

/// Expand one object id into the wem references beneath
/// it. `stack` holds the ids on the current expansion
/// path (the cycle guard).
#[allow(clippy::too_many_arguments)]
fn expand_object(
    bank: &BankGraph,
    object_id: u32,
    loose_wems: &HashMap<u32, u32>,
    external_wems: &HashMap<u32, u32>,
    out: &mut Expansion,
    stack: &mut Vec<u32>,
    depth: usize,
) {
    let Some(object) = bank.objects.get(&object_id) else {
        out.external_refs.insert(object_id);
        return;
    };
    if stack.contains(&object_id) || depth > MAX_EXPANSION_DEPTH {
        out.cycle_refs.insert(object_id);
        return;
    }
    match &object.data {
        ObjData::Sound { source_id, source_size, .. } => {
            let location = wem_location(bank, *source_id, loose_wems, external_wems);
            out.add_wem(*source_id, *source_size, location);
        }
        ObjData::MusicTrack { sources, .. } => {
            for (source_id, source_size) in sources {
                let location = wem_location(bank, *source_id, loose_wems, external_wems);
                out.add_wem(*source_id, *source_size, location);
            }
        }
        ObjData::RanSeq { children, playlist, .. } => {
            stack.push(object_id);
            for child in children.iter().chain(playlist.iter()) {
                expand_object(bank, *child, loose_wems, external_wems, out, stack, depth + 1);
            }
            stack.pop();
        }
        ObjData::Switch { children, switch_items, .. } => {
            stack.push(object_id);
            for child in children.iter().chain(switch_items.iter()) {
                expand_object(bank, *child, loose_wems, external_wems, out, stack, depth + 1);
            }
            stack.pop();
        }
        ObjData::Mixer { children, .. } | ObjData::MusicSegment { children, .. } => {
            stack.push(object_id);
            for child in children {
                expand_object(bank, *child, loose_wems, external_wems, out, stack, depth + 1);
            }
            stack.pop();
        }
        ObjData::Layer { children, assoc_children, .. } => {
            stack.push(object_id);
            for child in children.iter().chain(assoc_children.iter()) {
                expand_object(bank, *child, loose_wems, external_wems, out, stack, depth + 1);
            }
            stack.pop();
        }
        ObjData::MusicSwitch { children, tree_leaves, .. } => {
            stack.push(object_id);
            for child in children.iter().chain(tree_leaves.iter()) {
                expand_object(bank, *child, loose_wems, external_wems, out, stack, depth + 1);
            }
            stack.pop();
        }
        ObjData::MusicRanSeq { children, playlist_segments, .. } => {
            stack.push(object_id);
            for child in children.iter().chain(playlist_segments.iter()) {
                expand_object(bank, *child, loose_wems, external_wems, out, stack, depth + 1);
            }
            stack.pop();
        }
        ObjData::Event { action_ids } => {
            stack.push(object_id);
            for action_id in action_ids {
                expand_event_action(bank, *action_id, loose_wems, external_wems, out, stack, depth + 1);
            }
            stack.pop();
        }
        ObjData::Action(_) | ObjData::WalkOnly => {}
    }
}

/// Expand one action of an event being resolved through
/// a play_event chain (direct event expansion handles its
/// own actions in `build_event_row`; this helper serves
/// the nested case).
fn expand_event_action(
    bank: &BankGraph,
    action_id: u32,
    loose_wems: &HashMap<u32, u32>,
    external_wems: &HashMap<u32, u32>,
    out: &mut Expansion,
    stack: &mut Vec<u32>,
    depth: usize,
) {
    let Some(object) = bank.objects.get(&action_id) else {
        out.external_refs.insert(action_id);
        return;
    };
    let ObjData::Action(action) = &object.data else {
        out.external_refs.insert(action_id);
        return;
    };
    if matches!(action.action_class, "play" | "play_and_continue" | "play_event_unknown" | "play_event" | "event") {
        expand_object(bank, action.target, loose_wems, external_wems, out, stack, depth);
    }
}

/// Build one action's graph row: its class semantics and,
/// for playable classes, the resolution of its target.
fn build_action_row(
    bank: &BankGraph,
    action_id: u32,
    action: &ActionData,
    loose_wems: &HashMap<u32, u32>,
    external_wems: &HashMap<u32, u32>,
) -> Value {
    let mut row = json!({
        "action_class": action.action_class,
        "action_id": action_id,
        "action_type": action.action_type,
        "scope": action.scope,
        "target_id": action.target,
        "target_is_bus": action.is_bus,
    });
    if let Some(bank_id) = action.bank_id {
        row["bank_id"] = json!(bank_id);
    }
    if let Some(group) = action.state_group_id {
        row["state_group_id"] = json!(group);
    }
    if let Some(state) = action.state_id {
        row["state_id"] = json!(state);
    }
    if let Some(group) = action.switch_group_id {
        row["switch_group_id"] = json!(group);
    }
    if let Some(switch) = action.switch_id {
        row["switch_id"] = json!(switch);
    }
    let target_object = bank.objects.get(&action.target);
    row["target_type"] = match target_object {
        Some(object) => json!(hirc_type_name(object.object_type)),
        None => Value::Null,
    };
    let playable = matches!(
        action.action_class,
        "play" | "play_and_continue" | "play_event_unknown" | "play_event" | "event"
    );
    if action.is_bus {
        row["target_resolution"] = json!("bus");
    } else if !playable {
        row["target_resolution"] = json!(if target_object.is_some() {
            "object"
        } else {
            "external_object"
        });
    } else if target_object.is_none() {
        row["target_resolution"] = json!("external_object");
    } else {
        let mut expansion = Expansion::default();
        let mut stack = Vec::new();
        expand_object(bank, action.target, loose_wems, external_wems, &mut expansion, &mut stack, 0);
        row["target_resolution"] = json!(match target_object.map(|object| object.object_type) {
            Some(4) => "event",
            Some(8) | Some(18) => "bus",
            _ if !expansion.cycle_refs.is_empty() => "cycle",
            _ if !expansion.wem_refs.is_empty() => "wem",
            _ => "object",
        });
        row["wem_refs"] = json!(expansion.wem_refs);
        row["external_refs"] = json!(expansion.external_refs.iter().copied().collect::<Vec<u32>>());
        row["cycle_refs"] = json!(expansion.cycle_refs.iter().copied().collect::<Vec<u32>>());
    }
    row
}

/// Build one event's graph row with its actions and the
/// event-level wem/external/cycle rollup.
fn build_event_row(
    bank: &BankGraph,
    event_id: u32,
    action_ids: &[u32],
    loose_wems: &HashMap<u32, u32>,
    external_wems: &HashMap<u32, u32>,
) -> Value {
    let mut action_rows = Vec::new();
    let mut event_wems: Vec<Value> = Vec::new();
    let mut event_wem_keys: HashSet<(u32, u32)> = HashSet::new();
    let mut event_external: BTreeSet<u32> = BTreeSet::new();
    let mut event_cycles: BTreeSet<u32> = BTreeSet::new();
    let mut fully_resolved = true;
    for action_id in action_ids {
        let Some(object) = bank.objects.get(action_id) else {
            event_external.insert(*action_id);
            fully_resolved = false;
            action_rows.push(json!({
                "action_id": action_id,
                "target_resolution": "external_object",
            }));
            continue;
        };
        let ObjData::Action(action) = &object.data else {
            event_external.insert(*action_id);
            fully_resolved = false;
            action_rows.push(json!({
                "action_id": action_id,
                "target_resolution": "external_object",
            }));
            continue;
        };
        let row = build_action_row(bank, *action_id, action, loose_wems, external_wems);
        if let Some(refs) = row["wem_refs"].as_array() {
            for wem in refs {
                let key = (
                    wem["source_id"].as_u64().unwrap_or(0) as u32,
                    wem["size"].as_u64().unwrap_or(0) as u32,
                );
                if event_wem_keys.insert(key) {
                    event_wems.push(wem.clone());
                }
            }
        }
        if let Some(refs) = row["external_refs"].as_array() {
            for external in refs {
                if let Some(id) = external.as_u64() {
                    event_external.insert(id as u32);
                }
            }
        }
        if let Some(refs) = row["cycle_refs"].as_array() {
            for cycle in refs {
                if let Some(id) = cycle.as_u64() {
                    event_cycles.insert(id as u32);
                }
            }
        }
        if row["target_resolution"] == "external_object" {
            if matches!(action.action_class, "play" | "play_and_continue" | "play_event_unknown" | "play_event" | "event") {
                event_external.insert(action.target);
            }
        }
        action_rows.push(row);
    }
    if !event_external.is_empty() || !event_cycles.is_empty() {
        fully_resolved = false;
    }
    json!({
        "actions": action_rows,
        "cycle_refs": event_cycles.iter().copied().collect::<Vec<u32>>(),
        "external_refs": event_external.iter().copied().collect::<Vec<u32>>(),
        "fully_resolved": fully_resolved,
        "id": event_id,
        "wem_refs": event_wems,
    })
}

// ---------------------------------------------------------------------------
// Tool entry: census_akpk_event_graph.
// ---------------------------------------------------------------------------

/// Census one Wwise AKPK package's event→sound graph:
/// every bank accounted (parsed / unsupported_version /
/// failed-with-reason), every event with its actions and
/// the wem ids its playable targets resolve to. Graph
/// only — nothing is decoded or extracted.
pub fn census_akpk_event_graph(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, std::path::Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let bytes = std::fs::read(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read target: {error}"),
        )
    })?;
    if bytes.len() < 28 {
        return Err(mismatch(format!(
            "file is {} bytes; an AKPK package header alone is 28",
            bytes.len()
        )));
    }
    if &bytes[0..4] != AKPK_MAGIC {
        let found = String::from_utf8_lossy(&bytes[0..4]).into_owned();
        return Err(unsupported(format!(
            "not a Wwise AKPK package: magic is {found:?}, not \"AKPK\" (a \"GDPC\" file is a Godot PCK pack)"
        )));
    }
    let header_size = u32_le(&bytes, 4).unwrap_or(0);
    let version = u32_le(&bytes, 8).unwrap_or(0);
    let language_table_size = u32_le(&bytes, 12).unwrap_or(0);
    let banks_table_size = u32_le(&bytes, 16).unwrap_or(0);
    let wems_table_size = u32_le(&bytes, 20).unwrap_or(0);
    let external_table_size = u32_le(&bytes, 24).unwrap_or(0);
    let sizes_reconcile = header_size as usize
        == 24usize
            .saturating_add(language_table_size as usize)
            .saturating_add(banks_table_size as usize)
            .saturating_add(wems_table_size as usize)
            .saturating_add((external_table_size as usize).saturating_sub(4));
    let tables_end = 28usize
        .saturating_add(language_table_size as usize)
        .saturating_add(banks_table_size as usize)
        .saturating_add(wems_table_size as usize)
        .saturating_add(external_table_size as usize);
    let data_start = align16(tables_end);

    let mut limitations: Vec<String> = Vec::new();
    if !sizes_reconcile {
        limitations.push(format!(
            "header size {header_size} does not reconcile with the table sizes"
        ));
    }
    if version != 1 {
        limitations.push(format!(
            "AKPK version {version} is not the version 1 layout this reader was built against"
        ));
    }
    let languages_off = 28usize;
    let banks_off = languages_off + language_table_size as usize;
    let wems_off = banks_off + banks_table_size as usize;
    let external_off = wems_off + wems_table_size as usize;
    let languages = parse_languages(&bytes, languages_off, language_table_size);
    let bank_entries = parse_file_table(
        &bytes, banks_off, banks_table_size, 20, 0, 8, 16, 4, "banks", &mut limitations,
    );
    let wem_entries = parse_file_table(
        &bytes, wems_off, wems_table_size, 20, 0, 8, 16, 4, "wems", &mut limitations,
    );
    let external_entries = parse_file_table(
        &bytes, external_off, external_table_size, 24, 0, 12, 20, 8, "external wems",
        &mut limitations,
    );
    let loose_wems: HashMap<u32, u32> =
        wem_entries.iter().map(|entry| (entry.id, entry.size)).collect();
    let external_wems: HashMap<u32, u32> = external_entries
        .iter()
        .map(|entry| (entry.id, entry.size))
        .collect();

    let mut bank_names: BTreeMap<u32, String> = BTreeMap::new();
    let mut bank_rows: Vec<Value> = Vec::new();
    let mut banks_parsed = 0usize;
    let mut banks_unsupported = 0usize;
    let mut banks_failed = 0usize;
    let mut total_objects = 0u64;
    let mut total_events = 0u64;
    let mut events_fully_resolved = 0u64;
    let mut total_actions = 0u64;
    let mut total_wem_refs = 0u64;
    let mut wem_locations: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut total_external_refs = 0u64;
    let mut total_cycle_refs = 0u64;
    let mut object_type_totals: BTreeMap<u8, u64> = BTreeMap::new();

    let mut cursor = data_start;
    for (index, entry) in bank_entries.iter().enumerate() {
        let offset = cursor;
        cursor = align16(cursor.saturating_add(entry.size as usize));
        if offset + entry.size as usize > bytes.len() {
            banks_failed += 1;
            bank_rows.push(json!({
                "bank_id": entry.id,
                "bank_index": index,
                "failure_reason": format!(
                    "bank declares {} bytes at {offset}, past the end of the file",
                    entry.size
                ),
                "offset": offset,
                "size": entry.size,
                "status": "failed",
            }));
            continue;
        }
        let mut notes: Vec<String> = Vec::new();
        let graph = parse_bank_graph(
            &bytes,
            offset,
            entry.size as usize,
            index,
            &mut bank_names,
            &mut notes,
        );
        for note in &notes {
            limitations.push(note.clone());
        }
        total_objects += graph.hirc_object_count as u64;
        for (object_type, count) in &graph.object_type_counts {
            *object_type_totals.entry(*object_type).or_default() += *count as u64;
        }
        let mut row = json!({
            "bank_id": entry.id,
            "bank_index": index,
            "bkhd_version": graph.bkhd_version,
            "duplicate_object_ids": graph.duplicate_object_ids,
            "embedded_wem_count": graph.didx.len(),
            "hirc_object_count": graph.hirc_object_count,
            "language_id": entry.language_id,
            "object_type_counts": graph
                .object_type_counts
                .iter()
                .map(|(kind, count)| (kind.to_string(), *count))
                .collect::<BTreeMap<String, usize>>(),
            "offset": offset,
            "size": entry.size,
            "status": graph.status.as_str(),
        });
        if let Some(reason) = &graph.failure_reason {
            row["failure_reason"] = json!(reason);
        }
        match graph.status {
            BankStatus::Parsed => banks_parsed += 1,
            BankStatus::UnsupportedVersion => banks_unsupported += 1,
            BankStatus::Failed => banks_failed += 1,
        }
        if graph.status == BankStatus::Parsed {
            // Deterministic event order: object id.
            let mut event_ids: Vec<u32> = graph
                .objects
                .iter()
                .filter(|(_, object)| object.object_type == 4)
                .map(|(id, _)| *id)
                .collect();
            event_ids.sort_unstable();
            let mut event_rows = Vec::new();
            for event_id in &event_ids {
                let Some(object) = graph.objects.get(event_id) else {
                    continue;
                };
                let ObjData::Event { action_ids } = &object.data else {
                    continue;
                };
                total_events += 1;
                total_actions += action_ids.len() as u64;
                let event_row =
                    build_event_row(&graph, *event_id, action_ids, &loose_wems, &external_wems);
                if event_row["fully_resolved"].as_bool() == Some(true) {
                    events_fully_resolved += 1;
                }
                if let Some(refs) = event_row["wem_refs"].as_array() {
                    total_wem_refs += refs.len() as u64;
                    for wem in refs {
                        if let Some(location) = wem["location"].as_str() {
                            let key: &'static str = match location {
                                "embedded" => "embedded",
                                "loose" => "loose",
                                "external" => "external",
                                _ => "not_in_container",
                            };
                            *wem_locations.entry(key).or_default() += 1;
                        }
                    }
                }
                if let Some(refs) = event_row["external_refs"].as_array() {
                    total_external_refs += refs.len() as u64;
                }
                if let Some(refs) = event_row["cycle_refs"].as_array() {
                    total_cycle_refs += refs.len() as u64;
                }
                event_rows.push(event_row);
            }
            row["event_count"] = json!(event_rows.len());
            row["events"] = json!(event_rows);
        } else {
            row["event_count"] = json!(
                graph.object_type_counts.get(&4).copied().unwrap_or(0)
            );
            total_events += graph.object_type_counts.get(&4).copied().unwrap_or(0) as u64;
            row["events"] = json!([]);
        }
        bank_rows.push(row);
    }

    let mut evidence = Evidence::new("census_akpk_event_graph", "wwise");
    evidence.subject = Some(subject);
    let document = json!({
        "akpk": {
            "bank_count": bank_entries.len(),
            "bank_names_known": bank_names.len(),
            "banks_failed": banks_failed,
            "banks_parsed": banks_parsed,
            "banks_unsupported_version": banks_unsupported,
            "event_count": total_events,
            "events_fully_resolved": events_fully_resolved,
            "external_wem_count": external_entries.len(),
            "header_size": header_size,
            "header_sizes_reconcile": sizes_reconcile,
            "hirc_object_count": total_objects,
            "languages": languages,
            "loose_wem_count": wem_entries.len(),
            "supported_bkhd_version": SUPPORTED_BKHD_VERSION,
            "version": version,
        },
        "bank_names": bank_names
            .iter()
            .map(|(id, name)| (id.to_string(), name.clone()))
            .collect::<BTreeMap<String, String>>(),
        "banks": bank_rows,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "akpk_event_graph", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.coverage.examined = bank_entries.len() as u64;
    evidence.coverage.total = bank_entries.len() as u64;
    evidence.coverage.exhaustive = banks_failed == 0 && limitations.is_empty();
    for limitation in &limitations {
        evidence.add_unknown("akpk event graph", limitation.clone());
    }
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "event graph retention failed ({note}); the graph facts stand, but no proof can bind this run"
            ),
        );
    }
    evidence.add_finding(
        Finding::new(
            "akpk_event_graph",
            Confidence::Observed,
            json!({
                "action_count": total_actions,
                "bank_count": bank_entries.len(),
                "bank_names_known": bank_names.len(),
                "banks_failed": banks_failed,
                "banks_parsed": banks_parsed,
                "banks_unsupported_version": banks_unsupported,
                "cycle_ref_count": total_cycle_refs,
                "data_start": data_start,
                "event_count": total_events,
                "events_fully_resolved": events_fully_resolved,
                "export_digest": digest,
                "external_ref_count": total_external_refs,
                "format": "Wwise AKPK event->sound graph (HIRC object graph of every bank: events, actions, playable targets, wem id/size/location resolution)",
                "header_size": header_size,
                "header_sizes_reconcile": sizes_reconcile,
                "hirc_object_count": total_objects,
                "languages": languages,
                "object_type_counts": object_type_totals
                    .iter()
                    .map(|(kind, count)| (kind.to_string(), *count))
                    .collect::<BTreeMap<String, u64>>(),
                "supported_bkhd_version": SUPPORTED_BKHD_VERSION,
                "target_sha256": sha256,
                "version": version,
                "wem_ref_count": total_wem_refs,
                "wem_ref_locations": wem_locations
                    .iter()
                    .map(|(kind, count)| (kind.to_string(), *count))
                    .collect::<BTreeMap<String, u64>>(),
            }),
        )
        .with_limitation(
            "graph only: no wem or HCA payload is decoded, played, or extracted; wem references are ids, sizes and locations — vgmstream is the named decode oracle for rung 2",
        )
        .with_limitation(
            "HIRC layouts are validated for BKHD version 135 (the population of record); banks of any other version are accounted unsupported_version, never misparsed",
        )
        .with_limitation(
            "STMG global-settings chunks are inventoried by the container census but not parsed in this rung; STID bank-name tables are parsed and reported",
        ),
    );
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------------
// Planted fixtures. The layouts below encode BKHD v135
// HIRC bodies whose shapes were fixed by the population
// validation that preceded this reader (94,052 banks,
// exact consumption); the fixtures plant a known
// event→wem graph and check the reader recovers it.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn w_u16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    fn w_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    fn w_s32(out: &mut Vec<u8>, value: i32) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    fn w_f32(out: &mut Vec<u8>, value: f32) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    fn w_d64(out: &mut Vec<u8>, value: f64) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    /// Minimal v135 NodeBaseParams (no fx, no props, no
    /// positioning, no aux, no states, no RTPC).
    fn node_base(parent: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0); // bIsOverrideParentFX
        out.push(0); // uNumFx
        out.push(0); // bOverrideAttachmentParams
        w_u32(&mut out, 0); // OverrideBusId
        w_u32(&mut out, parent); // DirectParentID
        out.push(0); // priority bit vector
        out.push(0); // prop bundle base count
        out.push(0); // prop bundle ranged count
        out.push(0); // positioning bits
        out.push(0); // aux bits
        w_u32(&mut out, 0); // reflectionsAuxBus
        out.push(0); // adv settings: bit vector
        out.push(0); // virtual queue behavior
        w_u16(&mut out, 0); // max instances
        out.push(0); // below-threshold behavior
        out.push(0); // adv bit vector
        out.push(0); // state chunk: state prop count (var)
        out.push(0); // state chunk: state group count (var)
        w_u16(&mut out, 0); // initial RTPC count
        out
    }

    fn sound_body(source_id: u32, source_size: u32, parent: u32) -> Vec<u8> {
        let mut out = Vec::new();
        w_u32(&mut out, 0x0004_0001); // Vorbis source plugin
        out.push(0); // stream type
        w_u32(&mut out, source_id);
        w_u32(&mut out, source_size);
        out.push(0); // source bits
        out.extend_from_slice(&node_base(parent));
        out
    }

    fn play_action_body(target: u32, bank_id: u32) -> Vec<u8> {
        let mut out = Vec::new();
        w_u16(&mut out, 0x0402); // Play, scope 2
        w_u32(&mut out, target);
        out.push(0); // isBus
        out.push(0); // prop bundle base
        out.push(0); // prop bundle ranged
        out.push(0); // fade-curve bit vector
        w_u32(&mut out, bank_id);
        out
    }

    fn play_event_action_body(target: u32) -> Vec<u8> {
        let mut out = Vec::new();
        w_u16(&mut out, 0x2102); // PlayEvent, scope 2
        w_u32(&mut out, target);
        out.push(0);
        out.push(0);
        out.push(0);
        out
    }

    fn set_state_action_body(group: u32, state: u32) -> Vec<u8> {
        let mut out = Vec::new();
        w_u16(&mut out, 0x1202); // SetState, scope 2
        w_u32(&mut out, 0); // target
        out.push(0);
        out.push(0);
        out.push(0);
        w_u32(&mut out, group);
        w_u32(&mut out, state);
        out
    }

    fn event_body(action_ids: &[u32]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(action_ids.len() as u8); // varint count (< 128)
        for id in action_ids {
            w_u32(&mut out, *id);
        }
        out
    }

    fn mixer_body(children: &[u32], parent: u32) -> Vec<u8> {
        let mut out = node_base(parent);
        w_u32(&mut out, children.len() as u32);
        for child in children {
            w_u32(&mut out, *child);
        }
        out
    }

    fn ranseq_body(children: &[u32], parent: u32) -> Vec<u8> {
        let mut out = node_base(parent);
        w_u16(&mut out, 0); // loop count
        w_u16(&mut out, 0);
        w_u16(&mut out, 0);
        w_f32(&mut out, 0.0);
        w_f32(&mut out, 0.0);
        w_f32(&mut out, 0.0);
        w_u16(&mut out, 0); // avoid repeat
        out.push(0);
        out.push(0);
        out.push(0);
        out.push(0); // modes + bit vector
        w_u32(&mut out, children.len() as u32);
        for child in children {
            w_u32(&mut out, *child);
        }
        w_u16(&mut out, children.len() as u16); // playlist
        for child in children {
            w_u32(&mut out, *child);
            w_s32(&mut out, 100); // weight
        }
        out
    }

    fn hirc_object(object_type: u8, id: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(object_type);
        w_u32(&mut out, 4 + body.len() as u32);
        w_u32(&mut out, id);
        out.extend_from_slice(body);
        out
    }

    fn chunk(tag: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(tag);
        w_u32(&mut out, body.len() as u32);
        out.extend_from_slice(body);
        out
    }

    fn bkhd(version: u32, bank_id: u32) -> Vec<u8> {
        let mut body = Vec::new();
        w_u32(&mut body, version);
        w_u32(&mut body, bank_id);
        body.extend_from_slice(&[0u8; 20]);
        chunk(b"BKHD", &body)
    }

    /// Bank A of the planted graph (see the module docs
    /// of this test module for the shape).
    fn bank_a() -> Vec<u8> {
        let mut didx = Vec::new();
        w_u32(&mut didx, 777);
        w_u32(&mut didx, 0);
        w_u32(&mut didx, 16);
        let mut stid = Vec::new();
        w_u32(&mut stid, 1); // string type
        w_u32(&mut stid, 1); // entry count
        w_u32(&mut stid, 4242);
        stid.push(5);
        stid.extend_from_slice(b"BankA");
        let mut hirc = Vec::new();
        let objects: Vec<(u8, u32, Vec<u8>)> = vec![
            (2, 100, sound_body(777, 16, 200)),
            (2, 101, sound_body(888, 32, 200)),
            (2, 102, sound_body(889, 64, 200)),
            (7, 200, mixer_body(&[100, 101, 102], 300)),
            (5, 300, ranseq_body(&[200], 0)),
            (3, 400, play_action_body(300, 4242)),
            (3, 401, play_event_action_body(500)),
            (3, 402, play_action_body(999_999, 4242)),
            (3, 403, play_action_body(101, 4242)),
            (3, 404, play_action_body(102, 4242)),
            (3, 405, set_state_action_body(600, 601)),
            (4, 500, event_body(&[400])),
            (4, 501, event_body(&[401])),
            (4, 502, event_body(&[402])),
            (4, 503, event_body(&[403])),
            (4, 504, event_body(&[404])),
            (4, 505, event_body(&[405])),
        ];
        w_u32(&mut hirc, objects.len() as u32);
        for (object_type, id, body) in &objects {
            hirc.extend_from_slice(&hirc_object(*object_type, *id, body));
        }
        let mut bank = Vec::new();
        bank.extend_from_slice(&bkhd(135, 4242));
        bank.extend_from_slice(&chunk(b"DIDX", &didx));
        bank.extend_from_slice(&chunk(b"DATA", &[0x55u8; 16]));
        bank.extend_from_slice(&chunk(b"STID", &stid));
        bank.extend_from_slice(&chunk(b"HIRC", &hirc));
        bank
    }

    fn bank_b_unsupported() -> Vec<u8> {
        let mut hirc = Vec::new();
        w_u32(&mut hirc, 1);
        hirc.extend_from_slice(&hirc_object(4, 900, &event_body(&[])));
        let mut bank = Vec::new();
        bank.extend_from_slice(&bkhd(150, 4243));
        bank.extend_from_slice(&chunk(b"HIRC", &hirc));
        bank
    }

    fn parse_bank(bytes: &[u8]) -> (BankGraph, BTreeMap<u32, String>) {
        // parse_bank_graph works on the whole file image;
        // embed the bank at offset 0 of a scratch image.
        let mut names = BTreeMap::new();
        let mut notes = Vec::new();
        let graph = parse_bank_graph(bytes, 0, bytes.len(), 0, &mut names, &mut notes);
        (graph, names)
    }

    fn loose_external() -> (HashMap<u32, u32>, HashMap<u32, u32>) {
        let mut loose = HashMap::new();
        loose.insert(888, 32);
        (loose, HashMap::new())
    }

    fn event_row(graph: &BankGraph, event_id: u32) -> Value {
        let (loose, external) = loose_external();
        let object = graph.objects.get(&event_id).expect("event object");
        let ObjData::Event { action_ids } = &object.data else {
            panic!("not an event");
        };
        build_event_row(graph, event_id, action_ids, &loose, &external)
    }

    #[test]
    fn planted_bank_parses_with_stid_name() {
        let bank = bank_a();
        let (graph, names) = parse_bank(&bank);
        assert_eq!(graph.status, BankStatus::Parsed, "{:?}", graph.failure_reason);
        assert_eq!(graph.bkhd_version, Some(135));
        assert_eq!(graph.hirc_object_count, 17);
        assert_eq!(graph.didx.get(&777), Some(&16));
        assert_eq!(names.get(&4242).map(String::as_str), Some("BankA"));
    }

    #[test]
    fn planted_event_resolves_through_containers_to_embedded_wem() {
        let bank = bank_a();
        let (graph, _) = parse_bank(&bank);
        let row = event_row(&graph, 500);
        assert_eq!(row["fully_resolved"], true);
        assert_eq!(row["wem_refs"].as_array().unwrap().len(), 3);
        // All three sounds under the mixer resolve: 777
        // embedded, 888 loose, 889 not_in_container.
        let locations: BTreeMap<u32, &str> = row["wem_refs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|wem| {
                (
                    wem["source_id"].as_u64().unwrap() as u32,
                    wem["location"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(locations.get(&777), Some(&"embedded"));
        assert_eq!(locations.get(&888), Some(&"loose"));
        assert_eq!(locations.get(&889), Some(&"not_in_container"));
        let action = &row["actions"][0];
        assert_eq!(action["action_class"], "play");
        assert_eq!(action["target_resolution"], "wem");
        assert_eq!(action["bank_id"], 4242);
    }

    #[test]
    fn planted_play_event_chain_resolves() {
        let bank = bank_a();
        let (graph, _) = parse_bank(&bank);
        let row = event_row(&graph, 501);
        assert_eq!(row["actions"][0]["action_class"], "play_event");
        assert_eq!(row["actions"][0]["target_resolution"], "event");
        assert!(!row["wem_refs"].as_array().unwrap().is_empty());
        assert_eq!(row["fully_resolved"], true);
    }

    #[test]
    fn planted_external_target_is_named_not_failed() {
        let bank = bank_a();
        let (graph, _) = parse_bank(&bank);
        let row = event_row(&graph, 502);
        assert_eq!(row["actions"][0]["target_resolution"], "external_object");
        assert_eq!(row["external_refs"], json!([999_999]));
        assert_eq!(row["fully_resolved"], false);
    }

    #[test]
    fn planted_direct_sound_targets_classify_locations() {
        let bank = bank_a();
        let (graph, _) = parse_bank(&bank);
        let loose_row = event_row(&graph, 503);
        assert_eq!(loose_row["wem_refs"][0]["location"], "loose");
        let absent_row = event_row(&graph, 504);
        assert_eq!(absent_row["wem_refs"][0]["location"], "not_in_container");
        assert_eq!(absent_row["fully_resolved"], true);
    }

    #[test]
    fn planted_set_state_action_carries_state_ids() {
        let bank = bank_a();
        let (graph, _) = parse_bank(&bank);
        let row = event_row(&graph, 505);
        let action = &row["actions"][0];
        assert_eq!(action["action_class"], "set_state");
        assert_eq!(action["state_group_id"], 600);
        assert_eq!(action["state_id"], 601);
    }

    #[test]
    fn unsupported_bkhd_version_is_accounted_not_parsed() {
        let bank = bank_b_unsupported();
        let (graph, _) = parse_bank(&bank);
        assert_eq!(graph.status, BankStatus::UnsupportedVersion);
        assert!(graph.failure_reason.as_ref().unwrap().contains("150"));
        assert_eq!(graph.object_type_counts.get(&4), Some(&1));
    }

    #[test]
    fn corrupt_hirc_object_size_fails_the_bank_with_reason() {
        let mut bank = bank_a();
        // Corrupt the HIRC chunk: inflate the first
        // object's declared size past the chunk end.
        let hirc_tag_at = bank
            .windows(4)
            .position(|window| window == b"HIRC")
            .unwrap();
        let count_at = hirc_tag_at + 8;
        let first_size_at = count_at + 4 + 1;
        bank[first_size_at] = 0xFF;
        bank[first_size_at + 1] = 0xFF;
        let (graph, _) = parse_bank(&bank);
        assert_eq!(graph.status, BankStatus::Failed);
        assert!(graph.failure_reason.is_some());
    }

    #[test]
    fn planted_music_and_container_bodies_parse_exact() {
        // Music track with one source.
        let mut track = Vec::new();
        track.push(0); // flags
        w_u32(&mut track, 1); // source count
        w_u32(&mut track, 0x0004_0001);
        track.push(0);
        w_u32(&mut track, 777);
        w_u32(&mut track, 16);
        track.push(0);
        w_u32(&mut track, 0); // playlist count
        w_u32(&mut track, 0); // automation count
        track.extend_from_slice(&node_base(0));
        track.push(0); // track type
        w_s32(&mut track, 0); // look-ahead
        let mut cursor = Cursor::new(&track, 0, track.len());
        let parsed = parse_object_body(11, &mut cursor).expect("music track");
        assert!(cursor.exact());
        let ObjData::MusicTrack { sources, .. } = parsed else {
            panic!("wrong variant");
        };
        assert_eq!(sources, vec![(777, 16)]);

        // Music switch with a one-node decision tree
        // whose leaf is audio node 100.
        let mut switch = Vec::new();
        switch.push(0); // music flags
        switch.extend_from_slice(&node_base(0));
        w_u32(&mut switch, 0); // children count
        w_d64(&mut switch, 0.0);
        w_d64(&mut switch, 0.0);
        w_f32(&mut switch, 120.0);
        switch.push(4);
        switch.push(4);
        switch.push(0); // meter flag
        w_u32(&mut switch, 0); // stingers
        w_u32(&mut switch, 0); // transition rules
        switch.push(0); // continue playback
        w_u32(&mut switch, 0); // tree depth
        w_u32(&mut switch, 12); // tree size
        switch.push(0); // mode
        w_u32(&mut switch, 0); // node key
        w_u32(&mut switch, 100); // leaf audio node id
        w_u16(&mut switch, 0);
        w_u16(&mut switch, 0);
        let mut cursor = Cursor::new(&switch, 0, switch.len());
        let parsed = parse_object_body(12, &mut cursor).expect("music switch");
        assert!(cursor.exact());
        let ObjData::MusicSwitch { tree_leaves, .. } = parsed else {
            panic!("wrong variant");
        };
        assert_eq!(tree_leaves, vec![100]);

        // Music random/sequence container: one playlist
        // item (a segment) with no children.
        let mut ranseq = Vec::new();
        ranseq.push(0);
        ranseq.extend_from_slice(&node_base(0));
        w_u32(&mut ranseq, 0); // children
        w_d64(&mut ranseq, 0.0);
        w_d64(&mut ranseq, 0.0);
        w_f32(&mut ranseq, 120.0);
        ranseq.push(4);
        ranseq.push(4);
        ranseq.push(0);
        w_u32(&mut ranseq, 0); // stingers
        w_u32(&mut ranseq, 0); // rules
        w_u32(&mut ranseq, 1); // playlist item total
        w_u32(&mut ranseq, 700); // segment id
        w_u32(&mut ranseq, 701); // playlist item id
        w_u32(&mut ranseq, 0); // child count
        w_u32(&mut ranseq, 0); // ran/seq type
        w_u16(&mut ranseq, 0);
        w_u16(&mut ranseq, 0);
        w_u16(&mut ranseq, 0);
        w_u32(&mut ranseq, 100); // weight
        w_u16(&mut ranseq, 0); // avoid repeat
        ranseq.push(0);
        ranseq.push(0);
        let mut cursor = Cursor::new(&ranseq, 0, ranseq.len());
        let parsed = parse_object_body(13, &mut cursor).expect("music ranseq");
        assert!(cursor.exact());
        let ObjData::MusicRanSeq { playlist_segments, .. } = parsed else {
            panic!("wrong variant");
        };
        assert_eq!(playlist_segments, vec![700]);

        // Switch container with one switch group.
        let mut sw = node_base(0);
        sw.push(0); // group type
        w_u32(&mut sw, 55); // group id
        w_u32(&mut sw, 56); // default switch
        sw.push(0); // continuous validation
        w_u32(&mut sw, 1); // children count
        w_u32(&mut sw, 100);
        w_u32(&mut sw, 1); // switch group count
        w_u32(&mut sw, 57); // switch id
        w_u32(&mut sw, 1); // item count
        w_u32(&mut sw, 100);
        w_u32(&mut sw, 0); // switch param count
        let mut cursor = Cursor::new(&sw, 0, sw.len());
        let parsed = parse_object_body(6, &mut cursor).expect("switch container");
        assert!(cursor.exact());
        let ObjData::Switch { switch_items, .. } = parsed else {
            panic!("wrong variant");
        };
        assert_eq!(switch_items, vec![100]);

        // Sound whose source plugin carries a parameter
        // block (plugin type nibble 2).
        let mut sound = Vec::new();
        w_u32(&mut sound, 0x0004_0002);
        sound.push(0);
        w_u32(&mut sound, 777);
        w_u32(&mut sound, 16);
        sound.push(0);
        w_u32(&mut sound, 3); // param block size
        sound.extend_from_slice(&[1, 2, 3]);
        sound.extend_from_slice(&node_base(0));
        let mut cursor = Cursor::new(&sound, 0, sound.len());
        let parsed = parse_object_body(2, &mut cursor).expect("sound with plugin params");
        assert!(cursor.exact());
        let ObjData::Sound { source_id, .. } = parsed else {
            panic!("wrong variant");
        };
        assert_eq!(source_id, 777);
    }
}
