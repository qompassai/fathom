//! SRPG Studio project-database grammar — partial recovery
//! (Dominant Tale v0.9, SRPG Studio 1.324; single-specimen recovery
//! lane GT19, 2026-12-28 — see the lane account
//! `GT19-SRPG-GRAMMAR-ACCOUNT.md` in the corpus-build-gaps home).
//!
//! The decrypted `Project.srpgs` blob (see [`super::srpg_studio`])
//! is laid out as: a 16-byte resource key, a front region carrying
//! maps and event streams, a database region of per-table record
//! sequences, and tail index tables at EOF. This module implements
//! the record grammars that were recovered to a byte-exact
//! round-trip standard on the single extracted specimen, and
//! refuses — by name — the record shapes that resisted recovery.
//! Nothing here guesses: a decoder either consumes its record
//! exactly and re-encodes to the identical bytes, or returns a
//! [`Refusal`] naming the shape it met.
//!
//! # Proven shapes
//!
//! - **String chunk** — `[u32 byte_len][UTF-16LE bytes incl. NUL]`,
//!   or a bare `u32 0` for the empty string. Every database record
//!   opens with chunks of this form.
//! - **Anime/motion table** — records `[u32 id][u32 0][u32 kind]
//!   [name chunk]`, tiling exactly (196 records on the specimen).
//! - **Weapon record, family A** — `[name][desc][custom][empty]`
//!   chunks, a 14-u32 head (category, power, range min/max, hit,
//!   crit, weapon type, flags), a mid block (resource handle, an
//!   entry count and `(u32, u32)` entries), and a tail whose
//!   variable block is the flag triple `(1, 1, 1)` followed by
//!   three count-prefixed `(u32, u32)` sub-lists, closed by a
//!   bitfield and the `0x0001_0000` record terminator. 94 specimen
//!   records round-trip byte-exactly under this grammar.
//! - **Unit record prefix** — `[pre-name u32s][name][desc]`, then
//!   `[u32 len][36 bytes][u32 len]` (the length stored on both
//!   sides of a fixed 36-byte block), 11 u32 base values and
//!   8 u32 growth rates. The 30 player units of the specimen
//!   round-trip this prefix byte-exactly; the record tail
//!   (skill/support sub-lists, death quote, fixed end block) is
//!   characterised in the lane account but not grammar-closed.
//! - **Tail index tables** — at EOF: `[u32 count][u32 0]` then
//!   `count` `(u32, u32)` pairs; tiles exactly to EOF.
//!
//! # Refused shapes (named, not guessed)
//!
//! - Weapon family B: the variable tail block opens with a
//!   signed parameter array (spell/bonus weapons — Fire, Hail,
//!   the polearm class) instead of the `(1, 1, 1)` triple.
//! - Item records past the weapons run, skill records, state
//!   records, class records (large bodies with embedded
//!   level/skill sub-lists), the unit record tail, and the front
//!   map/event region: characterised in the lane account, grammar
//!   not closed on one specimen.

/// Why a decoder refused a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Input ended before the shape was complete.
    Truncated,
    /// A string chunk failed its own invariants (odd or oversized
    /// length, missing NUL terminator, non-printable content).
    BadChunk,
    /// The fourth chunk of a weapon record was not the expected
    /// empty chunk.
    BadEmptyChunk,
    /// A weapon mid block carried a nonzero reserved field or an
    /// implausible entry count.
    BadMid,
    /// The weapon tail did not carry the `(100, 12)` anchor or did
    /// not end with the `0x0001_0000` terminator.
    BadTailAnchor,
    /// The weapon variable tail block is family B (signed
    /// parameter array) — characterised, not grammar-closed.
    WeaponFamilyB,
    /// The weapon family-A sub-lists did not consume the variable
    /// block exactly.
    BadSubLists,
    /// A unit prefix length pair disagreed.
    BadUnitLengthPair,
    /// An anime record carried a nonzero reserved field.
    BadAnimeReserved,
}

fn u32_at(bytes: &[u8], pos: usize) -> Option<u32> {
    let s = bytes.get(pos..pos + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn i32_at(bytes: &[u8], pos: usize) -> Option<i32> {
    u32_at(bytes, pos).map(|v| v as i32)
}

/// One decoded string chunk: the text (without its NUL terminator)
/// and the total byte span consumed, length prefix included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub text: String,
    pub span: usize,
}

/// Decode the string chunk at `pos`.
///
/// Grammar: a `u32` byte length; zero means the empty string with
/// no payload; otherwise `length` bytes of UTF-16LE whose final
/// code unit is NUL and whose remaining content is printable.
pub fn decode_chunk(bytes: &[u8], pos: usize) -> Result<Chunk, Refusal> {
    let len = u32_at(bytes, pos).ok_or(Refusal::Truncated)? as usize;
    if len == 0 {
        return Ok(Chunk { text: String::new(), span: 4 });
    }
    if len < 2 || len % 2 != 0 || len > 8192 {
        return Err(Refusal::BadChunk);
    }
    let raw = bytes.get(pos + 4..pos + 4 + len).ok_or(Refusal::Truncated)?;
    if raw[len - 2..] != [0, 0] {
        return Err(Refusal::BadChunk);
    }
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let body = &units[..units.len() - 1];
    if body.iter().any(|&u| u < 32) {
        return Err(Refusal::BadChunk);
    }
    let text = String::from_utf16(body).map_err(|_| Refusal::BadChunk)?;
    Ok(Chunk { text, span: 4 + len })
}

/// Encode a string chunk exactly as [`decode_chunk`] reads it.
pub fn encode_chunk(text: &str) -> Vec<u8> {
    if text.is_empty() {
        return vec![0, 0, 0, 0];
    }
    let mut raw: Vec<u8> = Vec::with_capacity((text.len() + 1) * 2);
    for u in text.encode_utf16().chain(std::iter::once(0)) {
        raw.extend_from_slice(&u.to_le_bytes());
    }
    let mut out = Vec::with_capacity(4 + raw.len());
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&raw);
    out
}

/// One anime/motion table record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnimeRecord {
    pub id: u32,
    pub kind: u32,
    pub name: String,
}

/// Decode the anime record at `pos`: `[u32 id][u32 0][u32 kind]
/// [name chunk]`. Returns the record and its total span.
pub fn decode_anime(bytes: &[u8], pos: usize) -> Result<(AnimeRecord, usize), Refusal> {
    let id = u32_at(bytes, pos).ok_or(Refusal::Truncated)?;
    let reserved = u32_at(bytes, pos + 4).ok_or(Refusal::Truncated)?;
    if reserved != 0 {
        return Err(Refusal::BadAnimeReserved);
    }
    let kind = u32_at(bytes, pos + 8).ok_or(Refusal::Truncated)?;
    let name = decode_chunk(bytes, pos + 12)?;
    Ok((AnimeRecord { id, kind, name: name.text }, 12 + name.span))
}

/// Tile the anime table from `start`: decode records until one
/// refuses. Returns the records and the offset one past the last.
pub fn tile_anime_table(bytes: &[u8], start: usize) -> (Vec<AnimeRecord>, usize) {
    let mut out = Vec::new();
    let mut pos = start;
    while let Ok((rec, span)) = decode_anime(bytes, pos) {
        out.push(rec);
        pos += span;
    }
    (out, pos)
}

/// A weapon record (family A) with every field the grammar names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeaponRecord {
    pub name: String,
    pub desc: String,
    /// Custom-parameter text (a JS-object literal, or empty).
    pub custom: String,
    /// The 14-u32 head: `(1, 0, category, power, range_min,
    /// range_max, hit, crit, 1, 0, weapon_type, 0, 0, flags)` on
    /// the specimen; stored verbatim — the grammar fixes the
    /// shape, the field semantics are the editor's.
    pub head: [u32; 14],
    pub mid_handle: u32,
    pub mid_type: i32,
    pub mid_entries: Vec<(u32, u32)>,
    pub mid_trail_flag: u32,
    /// Tail fixed part: `(t0, 100, 12, 0, 0, icon, 0, d1, d2,
    /// price, weight, 0)`; stored verbatim.
    pub tail_fixed: [u32; 12],
    /// The three count-prefixed sub-lists of the variable block.
    pub tail_subs: [Vec<(u32, u32)>; 3],
    pub tail_bitfield: u32,
}

/// Decode the family-A weapon record at `pos`. Returns the record
/// and its total span. Family-B records refuse with
/// [`Refusal::WeaponFamilyB`].
pub fn decode_weapon(bytes: &[u8], pos: usize) -> Result<(WeaponRecord, usize), Refusal> {
    let mut p = pos;
    let mut chunks = Vec::with_capacity(4);
    for _ in 0..4 {
        let c = decode_chunk(bytes, p)?;
        p += c.span;
        chunks.push(c.text);
    }
    if !chunks[3].is_empty() {
        return Err(Refusal::BadEmptyChunk);
    }
    let mut head = [0u32; 14];
    for (i, slot) in head.iter_mut().enumerate() {
        *slot = u32_at(bytes, p + 4 * i).ok_or(Refusal::Truncated)?;
    }
    p += 56;
    let mid_handle = u32_at(bytes, p).ok_or(Refusal::Truncated)?;
    let mid_zero = u32_at(bytes, p + 4).ok_or(Refusal::Truncated)?;
    let count = u32_at(bytes, p + 8).ok_or(Refusal::Truncated)?;
    let mid_type = i32_at(bytes, p + 12).ok_or(Refusal::Truncated)?;
    if mid_zero != 0 || count > 40 {
        return Err(Refusal::BadMid);
    }
    p += 16;
    let mut mid_entries = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let a = u32_at(bytes, p).ok_or(Refusal::Truncated)?;
        let b = u32_at(bytes, p + 4).ok_or(Refusal::Truncated)?;
        mid_entries.push((a, b));
        p += 8;
    }
    let mut trail = [0u32; 4];
    for (i, slot) in trail.iter_mut().enumerate() {
        *slot = u32_at(bytes, p + 4 * i).ok_or(Refusal::Truncated)?;
    }
    if trail[..3] != [0, 0, 0] {
        return Err(Refusal::BadMid);
    }
    p += 16;
    // The tail's length is fixed by its own structure only once the
    // variable block is parsed; the terminator pair (bitfield,
    // 0x0001_0000) is located by parsing the variable block, not
    // by scanning.
    let mut tail_fixed = [0u32; 12];
    for (i, slot) in tail_fixed.iter_mut().enumerate() {
        *slot = u32_at(bytes, p + 4 * i).ok_or(Refusal::Truncated)?;
    }
    if tail_fixed[1] != 100 || tail_fixed[2] != 12 || tail_fixed[3] != 0 || tail_fixed[4] != 0
        || tail_fixed[6] != 0
    {
        return Err(Refusal::BadTailAnchor);
    }
    p += 48;
    let f0 = u32_at(bytes, p).ok_or(Refusal::Truncated)?;
    let f1 = u32_at(bytes, p + 4).ok_or(Refusal::Truncated)?;
    let f2 = u32_at(bytes, p + 8).ok_or(Refusal::Truncated)?;
    if (f0, f1, f2) != (1, 1, 1) {
        return Err(Refusal::WeaponFamilyB);
    }
    p += 12;
    let mut tail_subs: [Vec<(u32, u32)>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for sub in tail_subs.iter_mut() {
        let c = u32_at(bytes, p).ok_or(Refusal::Truncated)?;
        if c > 10 {
            return Err(Refusal::BadSubLists);
        }
        p += 4;
        for _ in 0..c {
            let a = u32_at(bytes, p).ok_or(Refusal::Truncated)?;
            let b = u32_at(bytes, p + 4).ok_or(Refusal::Truncated)?;
            sub.push((a, b));
            p += 8;
        }
    }
    let tail_bitfield = u32_at(bytes, p).ok_or(Refusal::Truncated)?;
    let term = u32_at(bytes, p + 4).ok_or(Refusal::Truncated)?;
    if term != 0x0001_0000 {
        return Err(Refusal::BadTailAnchor);
    }
    p += 8;
    Ok((
        WeaponRecord {
            name: chunks[0].clone(),
            desc: chunks[1].clone(),
            custom: chunks[2].clone(),
            head,
            mid_handle,
            mid_type,
            mid_entries,
            mid_trail_flag: trail[3],
            tail_fixed,
            tail_subs,
            tail_bitfield,
        },
        p - pos,
    ))
}

/// Re-encode a family-A weapon record. Byte-identical to the
/// input [`decode_weapon`] consumed — the round-trip proof.
pub fn encode_weapon(rec: &WeaponRecord) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&encode_chunk(&rec.name));
    out.extend_from_slice(&encode_chunk(&rec.desc));
    out.extend_from_slice(&encode_chunk(&rec.custom));
    out.extend_from_slice(&encode_chunk(""));
    for v in rec.head {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&rec.mid_handle.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(rec.mid_entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&rec.mid_type.to_le_bytes());
    for (a, b) in &rec.mid_entries {
        out.extend_from_slice(&a.to_le_bytes());
        out.extend_from_slice(&b.to_le_bytes());
    }
    for v in [0u32, 0, 0, rec.mid_trail_flag] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in rec.tail_fixed {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in [1u32, 1, 1] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for sub in &rec.tail_subs {
        out.extend_from_slice(&(sub.len() as u32).to_le_bytes());
        for (a, b) in sub {
            out.extend_from_slice(&a.to_le_bytes());
            out.extend_from_slice(&b.to_le_bytes());
        }
    }
    out.extend_from_slice(&rec.tail_bitfield.to_le_bytes());
    out.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    out
}

/// The proven prefix of a unit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitPrefix {
    pub name: String,
    pub desc: String,
    /// The length stored on both sides of the 36-byte block.
    pub block_len: u32,
    /// The fixed 36-byte block verbatim (all-zero on every player
    /// unit of the specimen; the grammar fixes the shape only).
    pub block: [u8; 36],
    /// 11 u32 base values, verbatim.
    pub base: [u32; 11],
    /// 8 u32 growth rates, verbatim.
    pub growths: [u32; 8],
}

/// Decode the unit prefix at the record's name chunk: name and
/// desc chunks, the length-paired 36-byte block, base values and
/// growths. Returns the prefix and the span through the growths;
/// the record tail beyond that span is not grammar-closed.
pub fn decode_unit_prefix(bytes: &[u8], pos: usize) -> Result<(UnitPrefix, usize), Refusal> {
    let mut p = pos;
    let name = decode_chunk(bytes, p)?;
    p += name.span;
    let desc = decode_chunk(bytes, p)?;
    p += desc.span;
    let block_len = u32_at(bytes, p).ok_or(Refusal::Truncated)?;
    let raw = bytes.get(p + 4..p + 40).ok_or(Refusal::Truncated)?;
    let mut block = [0u8; 36];
    block.copy_from_slice(raw);
    let block_len2 = u32_at(bytes, p + 40).ok_or(Refusal::Truncated)?;
    if block_len != block_len2 {
        return Err(Refusal::BadUnitLengthPair);
    }
    p += 44;
    let mut base = [0u32; 11];
    for (i, slot) in base.iter_mut().enumerate() {
        *slot = u32_at(bytes, p + 4 * i).ok_or(Refusal::Truncated)?;
    }
    p += 44;
    let mut growths = [0u32; 8];
    for (i, slot) in growths.iter_mut().enumerate() {
        *slot = u32_at(bytes, p + 4 * i).ok_or(Refusal::Truncated)?;
    }
    p += 32;
    Ok((
        UnitPrefix { name: name.text, desc: desc.text, block_len, block, base, growths },
        p - pos,
    ))
}

/// Re-encode a unit prefix; byte-identical to the consumed span.
pub fn encode_unit_prefix(rec: &UnitPrefix) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&encode_chunk(&rec.name));
    out.extend_from_slice(&encode_chunk(&rec.desc));
    out.extend_from_slice(&rec.block_len.to_le_bytes());
    out.extend_from_slice(&rec.block);
    out.extend_from_slice(&rec.block_len.to_le_bytes());
    for v in rec.base {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in rec.growths {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// One tail index table at EOF: `[u32 count][u32 0]` then `count`
/// `(u32, u32)` pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailIndex {
    pub pairs: Vec<(u32, u32)>,
}

/// Decode the tail index table whose header starts at `pos`;
/// returns the table and its span. Exactness to EOF is the
/// caller's check (`pos + span == bytes.len()` for the last one).
pub fn decode_tail_index(bytes: &[u8], pos: usize) -> Result<(TailIndex, usize), Refusal> {
    let count = u32_at(bytes, pos).ok_or(Refusal::Truncated)?;
    let zero = u32_at(bytes, pos + 4).ok_or(Refusal::Truncated)?;
    if zero != 0 || count > 100_000 {
        return Err(Refusal::BadTailAnchor);
    }
    let mut pairs = Vec::with_capacity(count as usize);
    let mut p = pos + 8;
    for _ in 0..count {
        let a = u32_at(bytes, p).ok_or(Refusal::Truncated)?;
        let b = u32_at(bytes, p + 4).ok_or(Refusal::Truncated)?;
        pairs.push((a, b));
        p += 8;
    }
    Ok((TailIndex { pairs }, p - pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_u32(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }

    #[test]
    fn chunk_round_trip() {
        for text in ["", "Argo", "A mysterious man", "{single:true}", "サファイアソフト"] {
            let enc = encode_chunk(text);
            let dec = decode_chunk(&enc, 0).expect("decode");
            assert_eq!(dec.text, text);
            assert_eq!(dec.span, enc.len());
        }
        // The empty chunk is a bare zero length — no payload.
        assert_eq!(encode_chunk(""), vec![0, 0, 0, 0]);
    }

    #[test]
    fn chunk_refuses_bad_shapes() {
        // Odd length.
        let mut v = Vec::new();
        push_u32(&mut v, 3);
        v.extend_from_slice(&[65, 0, 0]);
        assert_eq!(decode_chunk(&v, 0), Err(Refusal::BadChunk));
        // Missing NUL terminator.
        let mut v = Vec::new();
        push_u32(&mut v, 4);
        v.extend_from_slice(&[65, 0, 66, 0]);
        assert_eq!(decode_chunk(&v, 0), Err(Refusal::BadChunk));
    }

    fn specimen_weapon() -> Vec<u8> {
        // A family-A record shaped like the specimen's Short Sword.
        let mut v = Vec::new();
        v.extend_from_slice(&encode_chunk("Short Sword"));
        v.extend_from_slice(&encode_chunk("A basic blade"));
        v.extend_from_slice(&encode_chunk(""));
        v.extend_from_slice(&encode_chunk(""));
        for x in [1, 0, 0, 3, 1, 1, 100, 0, 1, 0, 0, 0, 0, 0] {
            push_u32(&mut v, x);
        }
        push_u32(&mut v, 0x0001_0000); // mid handle
        push_u32(&mut v, 0);
        push_u32(&mut v, 0); // entry count
        push_u32(&mut v, 0); // mid type
        for x in [0, 0, 0, 0] {
            push_u32(&mut v, x);
        }
        for x in [u32::MAX, 100, 12, 0, 0, 2, 0, 50, 50, 200, 7, 0] {
            push_u32(&mut v, x);
        }
        for x in [1, 1, 1] {
            push_u32(&mut v, x);
        }
        for _ in 0..3 {
            push_u32(&mut v, 0); // empty sub-lists
        }
        push_u32(&mut v, 260);
        push_u32(&mut v, 0x0001_0000);
        v
    }

    #[test]
    fn weapon_family_a_round_trip() {
        let bytes = specimen_weapon();
        let (rec, span) = decode_weapon(&bytes, 0).expect("decode");
        assert_eq!(span, bytes.len());
        assert_eq!(rec.name, "Short Sword");
        assert_eq!(rec.head[3], 3); // power
        assert_eq!(rec.tail_bitfield, 260);
        assert_eq!(encode_weapon(&rec), bytes);
    }

    #[test]
    fn weapon_family_b_refused_by_name() {
        let mut bytes = specimen_weapon();
        // Flip the variable-block flag triple to family B's shape.
        let tail_var = bytes.len() - 8 - 12 - 12;
        bytes[tail_var..tail_var + 4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(decode_weapon(&bytes, 0), Err(Refusal::WeaponFamilyB));
    }

    #[test]
    fn unit_prefix_round_trip() {
        let mut v = Vec::new();
        v.extend_from_slice(&encode_chunk("Argo"));
        v.extend_from_slice(&encode_chunk("A mysterious man"));
        push_u32(&mut v, 20);
        v.extend_from_slice(&[0u8; 36]);
        push_u32(&mut v, 20);
        for x in [9, 1, 7, 5, 5, 9, 4, 4, 5, 6, 0] {
            push_u32(&mut v, x);
        }
        for x in [45, 45, 20, 40, 25, 35, 50, 25] {
            push_u32(&mut v, x);
        }
        let (rec, span) = decode_unit_prefix(&v, 0).expect("decode");
        assert_eq!(span, v.len());
        assert_eq!(rec.block_len, 20);
        assert_eq!(encode_unit_prefix(&rec), v);
    }

    #[test]
    fn anime_and_tail_index_round_trip() {
        let mut v = Vec::new();
        push_u32(&mut v, 4);
        push_u32(&mut v, 0);
        push_u32(&mut v, 2);
        v.extend_from_slice(&encode_chunk("Swo(E) Wait"));
        let (rec, span) = decode_anime(&v, 0).expect("decode");
        assert_eq!(span, v.len());
        assert_eq!(rec.name, "Swo(E) Wait");

        let mut t = Vec::new();
        push_u32(&mut t, 3);
        push_u32(&mut t, 0);
        for (a, b) in [(100, 1), (100, 2), (100, 0)] {
            push_u32(&mut t, a);
            push_u32(&mut t, b);
        }
        let (idx, span) = decode_tail_index(&t, 0).expect("decode");
        assert_eq!(span, t.len());
        assert_eq!(idx.pairs.len(), 3);
    }
}
