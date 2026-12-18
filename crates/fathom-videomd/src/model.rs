//! Data model for the estate VIDEO.md profile (`videomd/1`).
//!
//! A package describes one reference video as layered, agent-readable
//! markdown: a card (`VIDEO.md` front matter), a timeline spine (one line
//! per shot), and one file per shot carrying the full provenance
//! classification. The format is adapted clean-room from rea-video's
//! VIDEO.md (Apache-2.0); see `FORMAT.md` in this crate for the profile
//! definition and the divergences from upstream.
//!
//! Contracts:
//! - Times are seconds (`f64`), finite and non-negative.
//! - Confidences and ratios are probabilities in `[0, 1]`; a
//!   classification's confidence plus its alternatives never exceeds 1
//!   (validated, never assumed).
//! - Every collection is bounded (see the `MAX_*` constants); readers
//!   refuse oversized input by name instead of truncating.

use std::fmt;

/// Format identifier written in every front-matter block.
pub const FORMAT_ID: &str = "videomd";
/// The only profile version this crate reads and writes.
pub const FORMAT_VERSION: u64 = 1;

/// Maximum shots in one package.
pub const MAX_SHOTS: usize = 100_000;
/// Maximum bytes read for `VIDEO.md`.
pub const MAX_CARD_BYTES: usize = 1 << 20;
/// Maximum bytes read for `video/timeline.md`.
pub const MAX_TIMELINE_BYTES: usize = 4 << 20;
/// Maximum bytes read for one shot file.
pub const MAX_SHOT_BYTES: usize = 1 << 20;
/// Maximum characters in a card description.
pub const MAX_DESCRIPTION_CHARS: usize = 1000;
/// Maximum characters in one timeline value.
pub const MAX_TIMELINE_VALUE_CHARS: usize = 160;
/// Tolerance for probability sums and made-mix agreement.
pub const PROB_EPS: f64 = 0.01;

/// How the moving picture of a shot was produced: the fine provenance
/// taxonomy. The headline classes (filmed / generated / coded) are
/// [`ProvenanceClass`]; every label maps to exactly one class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Provenance {
    /// Camera footage shot for this video (talking head, vlog, demo).
    LiveAction,
    /// AI-generated video (text/image/reference-to-video).
    AiVideo,
    /// A portrait driven to speak by audio (digital avatar).
    Avatar,
    /// 3D render (Blender/C4D/UE and similar).
    Cg3d,
    /// Code- or template-rendered picture (motion graphics, text, UI,
    /// charts, slide-style cards).
    CodeRender,
    /// Screen recording or screenshot.
    ScreenCapture,
    /// One still image with pan/zoom (Ken Burns).
    StillMotion,
    /// A held frame: an image or card that stays on screen.
    StaticHold,
    /// 2D animation (hand-drawn, Live2D, AE/Spine character animation).
    Anim2d,
    /// Stop-motion (physical puppets shot frame by frame).
    StopMotion,
    /// Film/TV footage cut in (commentary, montages, compilations).
    FilmFootage,
}

/// The headline provenance classes the estate classifies by: the
/// filmed / generated / coded trichotomy, plus the rendered, captured
/// and still classes the fine taxonomy needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProvenanceClass {
    /// Shot with a camera: `LiveAction`, `FilmFootage`.
    Filmed,
    /// Synthesised by a generative model: `AiVideo`, `Avatar`.
    Generated,
    /// Authored in code or templates: `CodeRender`.
    Coded,
    /// Rendered or drawn frame by frame: `Cg3d`, `Anim2d`, `StopMotion`.
    Rendered,
    /// Captured from a screen: `ScreenCapture`.
    Captured,
    /// A still image, moving or held: `StillMotion`, `StaticHold`.
    Still,
}

impl Provenance {
    /// All labels, in taxonomy order.
    pub const ALL: [Provenance; 11] = [
        Provenance::LiveAction,
        Provenance::AiVideo,
        Provenance::Avatar,
        Provenance::Cg3d,
        Provenance::CodeRender,
        Provenance::ScreenCapture,
        Provenance::StillMotion,
        Provenance::StaticHold,
        Provenance::Anim2d,
        Provenance::StopMotion,
        Provenance::FilmFootage,
    ];

    /// The wire id used in front matter and timeline lines.
    pub fn id(self) -> &'static str {
        match self {
            Provenance::LiveAction => "live_action",
            Provenance::AiVideo => "ai_video",
            Provenance::Avatar => "avatar",
            Provenance::Cg3d => "cg_3d",
            Provenance::CodeRender => "code_render",
            Provenance::ScreenCapture => "screen_capture",
            Provenance::StillMotion => "still_motion",
            Provenance::StaticHold => "static_hold",
            Provenance::Anim2d => "anim_2d",
            Provenance::StopMotion => "stop_motion",
            Provenance::FilmFootage => "film_footage",
        }
    }

    /// Parse a wire id; `None` for anything outside the taxonomy.
    pub fn from_id(id: &str) -> Option<Provenance> {
        Provenance::ALL.iter().copied().find(|p| p.id() == id)
    }

    /// The headline class of this label.
    pub fn class(self) -> ProvenanceClass {
        match self {
            Provenance::LiveAction | Provenance::FilmFootage => ProvenanceClass::Filmed,
            Provenance::AiVideo | Provenance::Avatar => ProvenanceClass::Generated,
            Provenance::CodeRender => ProvenanceClass::Coded,
            Provenance::Cg3d | Provenance::Anim2d | Provenance::StopMotion => {
                ProvenanceClass::Rendered
            }
            Provenance::ScreenCapture => ProvenanceClass::Captured,
            Provenance::StillMotion | Provenance::StaticHold => ProvenanceClass::Still,
        }
    }

    /// Whether the deterministic signal layer may decide this label.
    /// Drawn, stop-motion and cut-in film footage carry no pixel test:
    /// pixels cannot distinguish them, so the deterministic classifier
    /// returns them only as undecided candidates and an image reader
    /// (model, agent or human) must make the call.
    pub fn deterministic_decidable(self) -> bool {
        !matches!(
            self,
            Provenance::Anim2d | Provenance::StopMotion | Provenance::FilmFootage
        )
    }
}

impl fmt::Display for Provenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl ProvenanceClass {
    /// The wire id of the class.
    pub fn id(self) -> &'static str {
        match self {
            ProvenanceClass::Filmed => "filmed",
            ProvenanceClass::Generated => "generated",
            ProvenanceClass::Coded => "coded",
            ProvenanceClass::Rendered => "rendered",
            ProvenanceClass::Captured => "captured",
            ProvenanceClass::Still => "still",
        }
    }
}

impl fmt::Display for ProvenanceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

/// Who or what made a classification call (also used for card readers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecidedBy {
    /// Deterministic tooling (measurable from the media itself).
    Tools,
    /// A vision model.
    Model,
    /// An agent that looked at the frames.
    Agent,
    /// A human.
    Human,
}

impl DecidedBy {
    /// The wire id.
    pub fn id(self) -> &'static str {
        match self {
            DecidedBy::Tools => "tools",
            DecidedBy::Model => "model",
            DecidedBy::Agent => "agent",
            DecidedBy::Human => "human",
        }
    }

    /// Parse a wire id.
    pub fn from_id(id: &str) -> Option<DecidedBy> {
        match id {
            "tools" => Some(DecidedBy::Tools),
            "model" => Some(DecidedBy::Model),
            "agent" => Some(DecidedBy::Agent),
            "human" => Some(DecidedBy::Human),
            _ => None,
        }
    }
}

impl fmt::Display for DecidedBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

/// One shot's provenance classification: the decided label, how sure,
/// what else it could be, and who decided.
#[derive(Debug, Clone, PartialEq)]
pub struct Classification {
    /// The decided provenance label.
    pub label: Provenance,
    /// Confidence in the label, in `(0, 1]`.
    pub confidence: f64,
    /// Runner-up labels with their probabilities, strictly descending,
    /// each in `(0, 1)`; confidence + alternatives <= 1.
    pub alternatives: Vec<(Provenance, f64)>,
    /// Who made the call.
    pub decided_by: DecidedBy,
    /// The decider marked the call uncertain.
    pub uncertain: bool,
    /// Readers disagreed about the call.
    pub disputed: bool,
}

impl Classification {
    /// Low confidence is derived, never stored: below 0.6 and not a
    /// human call (a human correction is authoritative by definition).
    pub fn low_confidence(&self) -> bool {
        self.confidence < 0.6 && self.decided_by != DecidedBy::Human
    }

    /// Whether the shot needs a second look before it is trusted.
    pub fn needs_review(&self) -> bool {
        self.uncertain || self.disputed || self.low_confidence()
    }
}

/// AI post-production edits applied on top of a shot's base picture
/// (face swap, lip sync, restyling and friends). A shot has exactly one
/// base provenance; these marks record the mixed-provenance reality
/// without splitting the base label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AiEdit {
    /// Face swap.
    FaceSwap,
    /// Lip sync.
    LipSync,
    /// Restyling.
    Restyle,
    /// Outfit change.
    OutfitChange,
    /// Keying / background replacement.
    Keying,
    /// Object added or removed.
    ObjectEdit,
    /// Beauty filter.
    BeautyFilter,
}

impl AiEdit {
    /// The wire id.
    pub fn id(self) -> &'static str {
        match self {
            AiEdit::FaceSwap => "face_swap",
            AiEdit::LipSync => "lip_sync",
            AiEdit::Restyle => "restyle",
            AiEdit::OutfitChange => "outfit_change",
            AiEdit::Keying => "keying",
            AiEdit::ObjectEdit => "object_edit",
            AiEdit::BeautyFilter => "beauty_filter",
        }
    }

    /// Parse a wire id.
    pub fn from_id(id: &str) -> Option<AiEdit> {
        match id {
            "face_swap" => Some(AiEdit::FaceSwap),
            "lip_sync" => Some(AiEdit::LipSync),
            "restyle" => Some(AiEdit::Restyle),
            "outfit_change" => Some(AiEdit::OutfitChange),
            "keying" => Some(AiEdit::Keying),
            "object_edit" => Some(AiEdit::ObjectEdit),
            "beauty_filter" => Some(AiEdit::BeautyFilter),
            _ => None,
        }
    }
}

/// The kind of transition into a shot. A plain cut is written as the
/// absence of a transition, never as a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransitionKind {
    /// Jump cut.
    JumpCut,
    /// Fade through black or white.
    FadeThrough,
    /// Dissolve.
    Dissolve,
    /// Wipe.
    Wipe,
    /// Flash.
    Flash,
    /// Slide.
    Slide,
    /// Whip pan.
    Whip,
    /// Zoom.
    Zoom,
    /// Spin.
    Spin,
    /// Glitch.
    Glitch,
    /// Extension: blur transition.
    XBlur,
    /// Extension: shake transition.
    XShake,
    /// Extension: transition effect.
    XEffect,
    /// Extension: layout change.
    XMgTransition,
    /// Extension: morph.
    XMorph,
    /// Extension: match cut.
    XMatch,
}

impl TransitionKind {
    /// The wire id (`x-` ids are extensions outside the core taxonomy).
    pub fn id(self) -> &'static str {
        match self {
            TransitionKind::JumpCut => "jump_cut",
            TransitionKind::FadeThrough => "fade_through",
            TransitionKind::Dissolve => "dissolve",
            TransitionKind::Wipe => "wipe",
            TransitionKind::Flash => "flash",
            TransitionKind::Slide => "slide",
            TransitionKind::Whip => "whip",
            TransitionKind::Zoom => "zoom",
            TransitionKind::Spin => "spin",
            TransitionKind::Glitch => "glitch",
            TransitionKind::XBlur => "x-blur",
            TransitionKind::XShake => "x-shake",
            TransitionKind::XEffect => "x-effect",
            TransitionKind::XMgTransition => "x-mg_transition",
            TransitionKind::XMorph => "x-morph",
            TransitionKind::XMatch => "x-match",
        }
    }

    /// Parse a wire id.
    pub fn from_id(id: &str) -> Option<TransitionKind> {
        match id {
            "jump_cut" => Some(TransitionKind::JumpCut),
            "fade_through" => Some(TransitionKind::FadeThrough),
            "dissolve" => Some(TransitionKind::Dissolve),
            "wipe" => Some(TransitionKind::Wipe),
            "flash" => Some(TransitionKind::Flash),
            "slide" => Some(TransitionKind::Slide),
            "whip" => Some(TransitionKind::Whip),
            "zoom" => Some(TransitionKind::Zoom),
            "spin" => Some(TransitionKind::Spin),
            "glitch" => Some(TransitionKind::Glitch),
            "x-blur" => Some(TransitionKind::XBlur),
            "x-shake" => Some(TransitionKind::XShake),
            "x-effect" => Some(TransitionKind::XEffect),
            "x-mg_transition" => Some(TransitionKind::XMgTransition),
            "x-morph" => Some(TransitionKind::XMorph),
            "x-match" => Some(TransitionKind::XMatch),
            _ => None,
        }
    }
}

/// The role of a key frame inside a shot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyframeRole {
    /// First frame.
    First,
    /// Last frame.
    Last,
    /// A move starts.
    MoveStart,
    /// A move lands.
    MoveEnd,
    /// Turn / extreme.
    Extreme,
    /// An element enters.
    Enter,
    /// An element leaves.
    Exit,
    /// Framing change.
    Framing,
    /// Peak expression.
    Expression,
    /// Mid-transition.
    TransitionMid,
    /// Colour / light change.
    Light,
    /// On the beat.
    Beat,
    /// A key frame added on review.
    Missed,
    /// A picture change.
    Change,
}

impl KeyframeRole {
    /// The wire id.
    pub fn id(self) -> &'static str {
        match self {
            KeyframeRole::First => "first",
            KeyframeRole::Last => "last",
            KeyframeRole::MoveStart => "move_start",
            KeyframeRole::MoveEnd => "move_end",
            KeyframeRole::Extreme => "extreme",
            KeyframeRole::Enter => "enter",
            KeyframeRole::Exit => "exit",
            KeyframeRole::Framing => "framing",
            KeyframeRole::Expression => "expression",
            KeyframeRole::TransitionMid => "transition_mid",
            KeyframeRole::Light => "light",
            KeyframeRole::Beat => "beat",
            KeyframeRole::Missed => "missed",
            KeyframeRole::Change => "change",
        }
    }

    /// Parse a wire id.
    pub fn from_id(id: &str) -> Option<KeyframeRole> {
        match id {
            "first" => Some(KeyframeRole::First),
            "last" => Some(KeyframeRole::Last),
            "move_start" => Some(KeyframeRole::MoveStart),
            "move_end" => Some(KeyframeRole::MoveEnd),
            "extreme" => Some(KeyframeRole::Extreme),
            "enter" => Some(KeyframeRole::Enter),
            "exit" => Some(KeyframeRole::Exit),
            "framing" => Some(KeyframeRole::Framing),
            "expression" => Some(KeyframeRole::Expression),
            "transition_mid" => Some(KeyframeRole::TransitionMid),
            "light" => Some(KeyframeRole::Light),
            "beat" => Some(KeyframeRole::Beat),
            "missed" => Some(KeyframeRole::Missed),
            "change" => Some(KeyframeRole::Change),
            _ => None,
        }
    }
}

/// The source video a package describes.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceInfo {
    /// Source file name (as recorded at breakdown time).
    pub file: String,
    /// SHA-256 of the source file, lowercase hex, when measured.
    pub sha256: Option<String>,
    /// Duration in seconds.
    pub duration_s: f64,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Frames per second.
    pub fps: f64,
    /// Aspect ratio as written, e.g. `16:9`.
    pub aspect: String,
}

/// One entry of the card's made mix: a label's share of total duration.
#[derive(Debug, Clone, PartialEq)]
pub struct MixEntry {
    /// The provenance label.
    pub label: Provenance,
    /// Share of duration, in `[0, 1]`; all entries sum to ~1.
    pub ratio: f64,
}

/// The tool that produced a package.
#[derive(Debug, Clone, PartialEq)]
pub struct Generator {
    /// Generator name.
    pub name: String,
    /// Generator version.
    pub version: String,
}

/// The card: `VIDEO.md` front matter (layer L0 of the package).
#[derive(Debug, Clone, PartialEq)]
pub struct Card {
    /// Package name: a slug (lowercase, digits, single hyphens, <= 64).
    pub name: String,
    /// One-line description: what the video is, then how it was made.
    pub description: String,
    /// The source video.
    pub source: SourceInfo,
    /// Number of shots in the breakdown.
    pub shots: u32,
    /// Number of scenes, when the package has a scenes file.
    pub scenes: Option<u32>,
    /// Package-relative path of the transcript track, when present.
    pub transcript: Option<String>,
    /// Language tag of the breakdown.
    pub lang: String,
    /// Production methods by share of duration.
    pub made_mix: Vec<MixEntry>,
    /// Overall confidence in the breakdown, in `[0, 1]`.
    pub confidence: f64,
    /// Who has read the video so far (tools / model / agent / human).
    pub readers: Vec<DecidedBy>,
    /// Number of open questions recorded in the overview.
    pub open_questions: u32,
    /// The producing tool.
    pub generator: Generator,
}

/// The lossy timeline form of a classification: label plus whole-percent
/// confidence and runner-up. The shot file carries full precision; the
/// timeline is the spine a reader scans.
#[derive(Debug, Clone, PartialEq)]
pub struct MadeSummary {
    /// The decided label.
    pub label: Provenance,
    /// Confidence as a whole percent, 1..=100.
    pub confidence_pct: u8,
    /// Runner-up label and its whole percent.
    pub runner_up: Option<(Provenance, u8)>,
}

/// A transition as written on a timeline line.
#[derive(Debug, Clone, PartialEq)]
pub struct TransitionMark {
    /// The transition kind.
    pub kind: TransitionKind,
    /// Duration in seconds, when measured and >= 0.1.
    pub duration_s: Option<f64>,
}

/// Flags on a timeline line. All four are derived from the shot's full
/// classification; the validator cross-checks them against the shot file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimelineFlag {
    /// A human corrected the call.
    UserCorrection,
    /// Confidence below 0.6 (and not a human call).
    LowConfidence,
    /// The decider marked the call uncertain.
    ToConfirm,
    /// Readers disagreed.
    Disputed,
}

impl TimelineFlag {
    /// The wire id.
    pub fn id(self) -> &'static str {
        match self {
            TimelineFlag::UserCorrection => "user_correction",
            TimelineFlag::LowConfidence => "low_confidence",
            TimelineFlag::ToConfirm => "to_confirm",
            TimelineFlag::Disputed => "disputed",
        }
    }

    /// Parse a wire id.
    pub fn from_id(id: &str) -> Option<TimelineFlag> {
        match id {
            "user_correction" => Some(TimelineFlag::UserCorrection),
            "low_confidence" => Some(TimelineFlag::LowConfidence),
            "to_confirm" => Some(TimelineFlag::ToConfirm),
            "disputed" => Some(TimelineFlag::Disputed),
            _ => None,
        }
    }
}

/// One line of the timeline spine: one shot, its measured facts and its
/// (inferred) provenance. Keys ending in `~` in the text form are the
/// inferred ones (`made`, `material`); the rest are seen or measured.
#[derive(Debug, Clone, PartialEq)]
pub struct TimelineShot {
    /// 1-based shot index.
    pub index: u32,
    /// Start time in seconds.
    pub start_s: f64,
    /// End time in seconds.
    pub end_s: f64,
    /// Narrative role and the point it makes.
    pub story: Option<String>,
    /// What is on screen.
    pub seen: Option<String>,
    /// Performance: emotion, strength, face.
    pub act: Option<String>,
    /// Camera move id (e.g. `static`, `push_in`), or `unknown`.
    pub camera: String,
    /// Transition into this shot; `None` is a plain cut.
    pub transition: Option<TransitionMark>,
    /// Overlay kinds present (ids, e.g. `subtitle`, `styled_text`).
    pub overlays: Vec<String>,
    /// Inferred production method (the `made~` key).
    pub made: MadeSummary,
    /// Inferred material origin (the `material~` key).
    pub material: Option<String>,
    /// Remake route for this shot.
    pub remake: Option<String>,
    /// Review flags.
    pub flags: Vec<TimelineFlag>,
}

impl TimelineShot {
    /// Duration in seconds.
    pub fn duration_s(&self) -> f64 {
        self.end_s - self.start_s
    }
}

/// A beat inside a shot: a moment worth finding without splitting the
/// shot (a move's start, a landing, a turn).
#[derive(Debug, Clone, PartialEq)]
pub struct Beat {
    /// Time in seconds (within the shot).
    pub at_s: f64,
    /// What happens.
    pub what: String,
}

/// A picture layer of a composite shot (base picture, or a
/// picture-in-picture window covering part of it).
#[derive(Debug, Clone, PartialEq)]
pub struct Layer {
    /// Layer id (`main` for the base).
    pub id: String,
    /// `base` or `pip`.
    pub role: String,
    /// Normalised region `[x, y, w, h]`, each in `[0, 1]`.
    pub region: [f64; 4],
    /// What the layer shows, when recorded.
    pub seen: Option<String>,
}

/// A transition into a shot, in structured (shot-file) form.
#[derive(Debug, Clone, PartialEq)]
pub struct TransitionIn {
    /// The transition kind.
    pub kind: TransitionKind,
    /// Time span the transition occupies, when measured.
    pub span: Option<(f64, f64)>,
    /// Direction, when applicable.
    pub direction: Option<String>,
    /// What the transition passes through, when applicable.
    pub via: Option<String>,
    /// Mode, when applicable.
    pub mode: Option<String>,
}

/// Frame image paths recorded for a shot.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Frames {
    /// Contact sheet path.
    pub sheet: Option<String>,
    /// First-frame image path.
    pub first: Option<String>,
    /// Last-frame image path.
    pub last: Option<String>,
}

/// One shot in full (layer L3): `video/shots/<NN>.md`.
#[derive(Debug, Clone, PartialEq)]
pub struct ShotDetail {
    /// 1-based shot index.
    pub index: u32,
    /// Start time in seconds.
    pub start_s: f64,
    /// End time in seconds.
    pub end_s: f64,
    /// Camera move id.
    pub camera: String,
    /// Overlay kinds present (ids).
    pub overlays: Vec<String>,
    /// The full provenance classification (the `inferred` block).
    pub inferred: Classification,
    /// Whether the shot embeds real material a remake must obtain.
    pub real_material: bool,
    /// AI edits applied over the base picture (estate extension).
    pub ai_edits: Vec<AiEdit>,
    /// Scene number, when the package has scenes.
    pub scene: Option<u32>,
    /// Beats inside the shot.
    pub beats: Vec<Beat>,
    /// Composite layers, when the picture is a composite.
    pub layers: Vec<Layer>,
    /// Transition into this shot.
    pub transition_in: Option<TransitionIn>,
    /// Key frames: (time, role).
    pub keyframes: Vec<(f64, KeyframeRole)>,
    /// Frame image paths.
    pub frames: Frames,
    /// The verdict phrase from the shot file's heading.
    pub verdict: String,
    /// The shot file's body below the heading, verbatim.
    pub body: String,
    /// The front matter's recorded token estimate of the body.
    pub tokens: u64,
}

/// One line of the package map: a file, its rough token size, and when
/// to read it.
#[derive(Debug, Clone, PartialEq)]
pub struct MapEntry {
    /// Package-relative path.
    pub path: String,
    /// Rough token count; `None` is written as `-`.
    pub tokens: Option<u64>,
    /// What is in the file.
    pub title: String,
    /// When to read it.
    pub when: String,
}

/// A span of shots forming one scene (long videos only).
#[derive(Debug, Clone, PartialEq)]
pub struct SceneSpan {
    /// 1-based scene number.
    pub n: u32,
    /// Start time in seconds.
    pub start_s: f64,
    /// End time in seconds.
    pub end_s: f64,
    /// First shot index.
    pub first_shot: u32,
    /// Last shot index.
    pub last_shot: u32,
    /// What the scene does in the story.
    pub story: Option<String>,
}

/// A whole VIDEO.md package in memory.
#[derive(Debug, Clone, PartialEq)]
pub struct Package {
    /// The card.
    pub card: Card,
    /// The `VIDEO.md` body (overview + map), verbatim.
    pub body: String,
    /// The map entries parsed out of the body.
    pub map: Vec<MapEntry>,
    /// The timeline spine.
    pub timeline: Vec<TimelineShot>,
    /// The timeline file's recorded token estimate.
    pub timeline_tokens: u64,
    /// Scenes, when the package has a scenes file.
    pub scenes: Vec<SceneSpan>,
    /// The scenes file's recorded token estimate.
    pub scenes_tokens: u64,
    /// Per-shot detail, in shot order.
    pub shots: Vec<ShotDetail>,
}

impl Package {
    /// The shot detail for a 1-based index, when present.
    pub fn shot(&self, index: u32) -> Option<&ShotDetail> {
        self.shots.iter().find(|s| s.index == index)
    }

    /// The made mix recomputed from the timeline: each label's share of
    /// total timeline duration, in first-appearance order.
    pub fn computed_made_mix(&self) -> Vec<MixEntry> {
        let total: f64 = self.timeline.iter().map(|s| s.duration_s()).sum();
        let mut out: Vec<MixEntry> = Vec::new();
        if total <= 0.0 {
            return out;
        }
        for shot in &self.timeline {
            let d = shot.duration_s();
            if let Some(e) = out.iter_mut().find(|e| e.label == shot.made.label) {
                e.ratio += d / total;
            } else {
                out.push(MixEntry {
                    label: shot.made.label,
                    ratio: d / total,
                });
            }
        }
        out
    }
}

/// Rough token estimate of a text body: ~4 ASCII characters per token,
/// ~0.75 tokens per non-ASCII character, plus 1. Used for the `tokens`
/// front-matter field; readers treat it as approximate by design.
pub fn estimate_tokens(text: &str) -> u64 {
    let ascii = text.chars().filter(|c| c.is_ascii()).count() as f64;
    let other = text.chars().count() as f64 - ascii;
    (ascii / 4.0 + other * 0.75) as u64 + 1
}

/// Whether a string is a valid card slug: lowercase letters, digits and
/// single hyphens, at most 64 characters, no leading/trailing hyphen.
pub fn is_valid_slug(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 || s.starts_with('-') || s.ends_with('-') {
        return false;
    }
    let mut prev_hyphen = false;
    for c in s.chars() {
        match c {
            'a'..='z' | '0'..='9' => prev_hyphen = false,
            '-' => {
                if prev_hyphen {
                    return false;
                }
                prev_hyphen = true;
            }
            _ => return false,
        }
    }
    true
}

/// Format a seconds value for front matter: rounded to milliseconds,
/// trailing zeros trimmed (`12.3`, `12.345`, `12.0`).
pub fn fmt_s3(v: f64) -> String {
    let ms = (v * 1000.0).round() / 1000.0;
    if ms == ms.trunc() {
        format!("{ms:.1}")
    } else {
        let s = format!("{ms:.3}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Format a probability for front matter (shortest round-trip form).
pub fn fmt_prob(v: f64) -> String {
    if v == v.trunc() {
        format!("{v:.1}")
    } else {
        format!("{v}")
    }
}
