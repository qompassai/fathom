//! Packed IL2CPP metadata decode, miHoYo packing class
//! (SPEC §9.3 adjacent): the descriptor-driven per-record
//! transform recovered by the M5 static-RE lane (record of
//! record: AMENDMENT-M5-20261217.md §P2) as an original
//! Rust implementation.
//!
//! Contract: the inputs are the GameAssembly PE carrying
//! the format's descriptor struct, the MHY-headed global
//! metadata blob, and the startup metadata file. The
//! descriptor is located in the PE by signature and
//! self-validation — no build-specific offset, size, or
//! count is embedded; every table's location and size is
//! derived from the located descriptor. The transform's
//! code constants (per-field deobfuscation constants, the
//! keystream constants, and the 0x198 global base the
//! reader code itself uses) are the format class's
//! constants, recovered from the reader code.
//!
//! Failure behaviour: every structural identity the
//! format guarantees is checked during decode; any
//! violation — a missing magic, an inconsistent
//! descriptor, a broken image identity, a duplicate
//! (image, token) key, an out-of-partition method — is a
//! typed error naming the failed check, returned before
//! any output exists. Nothing is decoded silently.
//!
//! Bounds: each input is capped at `INPUT_BYTES_MAX`;
//! record counts are capped at `METHODS_MAX` /
//! `IMAGES_MAX`; all offset arithmetic is checked.

use serde::Serialize;
use std::collections::HashSet;

use fathom_core::error::{ErrorCode, FathomError};

/// Global-file base the reader code itself applies to
/// every descriptor offset into the global blob.
const GLOBAL_BASE: u64 = 0x198;
/// The descriptor struct is read as 105 dwords (M5 §P1).
const DESCRIPTOR_DWORDS: usize = 105;
/// Largest descriptor byte offset this decode reads
/// (G_B+0x160) plus one dword.
const DESCRIPTOR_BYTES_MIN: usize = 0x164;

/// Input cap per artefact (bytes): the proven instance's
/// global blob is 129,027,592 B; the cap is headroom,
/// not a target.
pub const INPUT_BYTES_MAX: usize = 1 << 32;
/// Method-record cap: the proven instance carries
/// 889,135; the cap bounds allocation on corrupt input.
const METHODS_MAX: u32 = 1 << 25;
/// Image-record cap: the proven instance carries 175.
const IMAGES_MAX: u32 = 1 << 16;

// Descriptor deobfuscation constants (reader code, M5 §P2).
const STR_OFF_XOR: u32 = 0x092D_6F59;
const METHOD_OFF_XOR: u32 = 0x69B1_20D1;
const METHOD_BYTES_XOR: u32 = 0x7089_194E;
const TYPE_BYTES_XOR: u32 = 0x78D0_8CD0;
const FIELD_BYTES_XOR: u32 = 0x1C74_B694;
const IMAGE_BYTES_XOR: u32 = 0x76D7_E0F8;
const ASM_COUNT_ADD: u32 = 0xAC96_8A65;
const IMAGE_OFF_ADD: u32 = 0xD456_59FB;
const ASM_A_OFF_XOR: u32 = 0x28F4_ED11;
const ASM_B_OFF_ADD: u32 = 0xE452_AFD8;
const PAIR_OFF_ADD: u32 = 0xC7D7_9062;
const PAIR_BYTES_ADD: u32 = 0xFB17_6C95;

// String keystream constants (reader code, M5 §P2).
const STR_SEED_XOR: u64 = 0x41AE_49AC_3A6C_68A0;
const STR_SEED_A: u64 = 0xE7CD_E259_D920_0326;
const STR_SEED_B: u64 = 0x4B09_DFA1_24FC_93D0;
const STR_WORD_STEP: u64 = 0x703E_7322_025D_BE7C;

// Image keystream constants (reader code, M5 §P2).
const IMG_IDX_MUL: u64 = 0x62C3;
const IMG_T1_XOR: u64 = 0x1F31_AC2C;
const IMG_T2_MUL: u64 = 0x4FB2_EF13;
const IMG_K_MUL: u32 = 0x3CDC_FC86;
const IMG_K2_ADD: u32 = 0x7EDE_2505;
const IMG_NAME_ADD: u32 = 0x1378_035D;
const IMG_TYPE_START_ADD: u32 = 0x7FF8_73D7;
const IMG_TYPE_COUNT_ADD: u32 = 0x7BC3_BAAD;
const IMG_ASM_XOR: u32 = 0x423C_A72D;
const IMG_F1C_ADD: u32 = 0x970A_4FB6;
const IMG_F3C_ADD: u32 = 0x6792_03F0;
const IMG_F40_ADD: u32 = 0x3614_7D3A;
const IMG_F28_XOR: u32 = 0x2272_0F1D;

// Assembly source-A keystream constants (M5 §P2).
const ASM_A_MUL: u64 = 0x0A37_49D9_0550;
const ASM_A_ADD: u32 = 0x7F57_2D95;
const ASM_A_XOR: u32 = 0x6FCD_0D9D;
const ASM_A_IMG_ADD: u32 = 0xE437_24B6;
const ASM_A_F0_XOR: u32 = 0x5166_CA6A;
const ASM_A_F0_ADD: u32 = 0x4217_7B2D;
const ASM_A_F8_ADD: u32 = 0x1678_F2E7;
const ASM_A_FC_XOR1: u32 = 0x2A0A_B1F9;
const ASM_A_FC_XOR2: u32 = 0x3AB3_A0A5;

// Assembly source-B keystream constants (M5 §P2).
const ASM_B_MUL: u64 = 0x02A1_2425_1D50;
const ASM_B_XOR: u32 = 0x5887_CFAD;
const ASM_B_KMUL: u32 = 0x3A86_E8A6;

/// The recovered descriptor directory: every table's
/// location and size, deobfuscated from the located
/// descriptor struct. Offsets into the global blob are
/// the descriptor's own values (the reader adds
/// `GLOBAL_BASE` when addressing); offsets into the
/// startup file are absolute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DescriptorDirectory {
    /// RVA of the located descriptor struct in the PE.
    pub descriptor_rva: u32,
    pub string_blob_offset: u32,
    pub method_table_offset: u32,
    pub method_table_bytes: u32,
    pub type_table_bytes: u32,
    pub field_table_bytes: u32,
    pub image_table_bytes: u32,
    pub image_count: u32,
    pub assembly_count: u32,
    pub image_table_startup_offset: u32,
    pub assembly_a_offset: u32,
    pub assembly_b_offset: u32,
    pub pair_table_offset: u32,
    pub pair_table_bytes: u32,
    pub pair_count: u32,
}

/// One decoded image record (40 B packed source).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImageRecord {
    pub index: u32,
    pub name_id: u32,
    pub name: String,
    pub type_start: u32,
    pub type_count: u32,
    pub assembly_index: i32,
    pub f_1c: u32,
    pub f_3c: u32,
    pub f_40: u32,
    pub f_28: u32,
}

/// One decoded assembly record: the 16 B source fully
/// field-decoded; the 44 B source at its post-keystream
/// stage (its per-field constants are not enumerated in
/// the recovered specification).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssemblyRecord {
    pub index: u32,
    pub image_index: i32,
    pub f0: u32,
    pub f8: u32,
    pub fc: u32,
    pub b_stage1_dwords: [u32; 11],
}

/// One decoded method record (30 B plain source) with
/// its token→name resolution applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MethodRecord {
    pub index: u32,
    pub type_index: u32,
    pub image: String,
    pub token: u32,
    pub name_id: u32,
    pub name: String,
    pub f0: u32,
    pub f12: u32,
    pub tail: String,
}

/// The startup pair table, characterised in place
/// (stored plain; M5 §P3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PairSummary {
    pub count: u32,
    /// Pairs whose first dword names a method index in
    /// range — an observed fact, reported, not enforced.
    pub first_dword_in_range: u32,
}

/// Observed facts the decode established but does not
/// enforce as identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidationFacts {
    /// Assembly records whose decoded image_index equals
    /// their own index (175/175 on the proven instance).
    pub assembly_image_index_self: u32,
    /// Type-table elements implied by the descriptor's
    /// type-table byte size (100,861 on the proven
    /// instance).
    pub type_table_elements: u32,
    /// Types the image partition covers: the partition is
    /// contiguous from zero and ends here (100,859 on the
    /// proven instance - a 2-element unowned tail follows
    /// it in the type table; the M5 record's prose sum of
    /// 100,861 is corrected by its own decoded output,
    /// which sums to 100,859).
    pub type_partition_end: u32,
}

/// The full decode: descriptor, tables, and facts.
#[derive(Debug, Clone, Serialize)]
pub struct Decoded {
    pub descriptor: DescriptorDirectory,
    pub images: Vec<ImageRecord>,
    pub assemblies: Vec<AssemblyRecord>,
    pub methods: Vec<MethodRecord>,
    pub pairs: PairSummary,
    pub facts: ValidationFacts,
}

fn integrity(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn unsupported(message: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message)
}

fn rd_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let word: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(word))
}

fn rd_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let word: [u8; 8] = bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(word))
}

/// Reinterpret a u32 as its signed value (the reference
/// decoder's `s32`).
fn s32(value: u32) -> i32 {
    value as i32
}

struct Section {
    vsize: u32,
    vaddr: u32,
    raw_size: u32,
    raw_ptr: u32,
}

impl Section {
    fn span(&self) -> u32 {
        self.vsize.max(self.raw_size)
    }
}

/// Parse the PE section table (the reference decoder's
/// minimal reader, M5 tooling pattern).
fn parse_sections(dll: &[u8]) -> Result<Vec<Section>, FathomError> {
    if dll.len() < 0x40 || &dll[0..2] != b"MZ" {
        return Err(unsupported(
            "packed_il2cpp: target is not a PE (no MZ signature)".to_string(),
        ));
    }
    let peoff = rd_u32(dll, 0x3C)
        .ok_or_else(|| unsupported("packed_il2cpp: target too small for a PE header".to_string()))?
        as usize;
    if dll.get(peoff..peoff + 4) != Some(b"PE\0\0".as_slice()) {
        return Err(unsupported(
            "packed_il2cpp: target has no PE signature".to_string(),
        ));
    }
    let nsec = u32::from(u16::from_le_bytes(
        dll.get(peoff + 6..peoff + 8)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| unsupported("packed_il2cpp: truncated COFF header".to_string()))?,
    ));
    if nsec == 0 || nsec > 96 {
        return Err(unsupported(format!(
            "packed_il2cpp: implausible section count {nsec}"
        )));
    }
    let opt_size = usize::from(u16::from_le_bytes(
        dll.get(peoff + 20..peoff + 22)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| unsupported("packed_il2cpp: truncated COFF header".to_string()))?,
    ));
    let secoff = peoff + 24 + opt_size;
    let mut sections = Vec::with_capacity(nsec as usize);
    for i in 0..nsec as usize {
        let off = secoff + i * 40;
        let vsize = rd_u32(dll, off + 8)
            .ok_or_else(|| unsupported("packed_il2cpp: truncated section table".to_string()))?;
        let vaddr = rd_u32(dll, off + 12)
            .ok_or_else(|| unsupported("packed_il2cpp: truncated section table".to_string()))?;
        let raw_size = rd_u32(dll, off + 16)
            .ok_or_else(|| unsupported("packed_il2cpp: truncated section table".to_string()))?;
        let raw_ptr = rd_u32(dll, off + 20)
            .ok_or_else(|| unsupported("packed_il2cpp: truncated section table".to_string()))?;
        sections.push(Section {
            vsize,
            vaddr,
            raw_size,
            raw_ptr,
        });
    }
    Ok(sections)
}

/// The bytes at `rva` for `len`, resolved through the
/// section table; a range outside every section is a
/// named truncation failure.
fn rva_bytes<'a>(
    dll: &'a [u8],
    sections: &[Section],
    rva: u32,
    len: usize,
) -> Result<&'a [u8], FathomError> {
    for section in sections {
        let span = section.span();
        if section.vaddr <= rva && rva < section.vaddr.saturating_add(span) {
            let start = (section.raw_ptr + (rva - section.vaddr)) as usize;
            return dll.get(start..start + len).ok_or_else(|| {
                FathomError::new(
                    ErrorCode::Truncated,
                    format!("packed_il2cpp: RVA 0x{rva:x} range overruns the PE file"),
                )
            });
        }
    }
    Err(FathomError::new(
        ErrorCode::Truncated,
        format!("packed_il2cpp: RVA 0x{rva:x} is in no section"),
    ))
}

/// Deobfuscate one descriptor directory from its 105
/// stored dwords (M5 §P2's directory, field for field).
fn build_directory(rva: u32, d: &[u32; DESCRIPTOR_DWORDS]) -> DescriptorDirectory {
    let image_bytes = d[0x7C / 4] ^ IMAGE_BYTES_XOR;
    let pair_bytes = d[0x30 / 4].wrapping_add(PAIR_BYTES_ADD);
    DescriptorDirectory {
        descriptor_rva: rva,
        string_blob_offset: d[0x108 / 4] ^ STR_OFF_XOR,
        method_table_offset: d[0x158 / 4] ^ METHOD_OFF_XOR,
        method_table_bytes: d[0x48 / 4] ^ METHOD_BYTES_XOR,
        type_table_bytes: d[0xC4 / 4] ^ TYPE_BYTES_XOR,
        field_table_bytes: d[0x154 / 4] ^ FIELD_BYTES_XOR,
        image_table_bytes: image_bytes,
        image_count: image_bytes / 40,
        assembly_count: d[0x114 / 4].wrapping_add(ASM_COUNT_ADD) >> 4,
        image_table_startup_offset: d[0xF4 / 4].wrapping_add(IMAGE_OFF_ADD),
        assembly_a_offset: d[0xF0 / 4] ^ ASM_A_OFF_XOR,
        assembly_b_offset: d[0x160 / 4].wrapping_add(ASM_B_OFF_ADD),
        pair_table_offset: d[0x120 / 4].wrapping_add(PAIR_OFF_ADD),
        pair_table_bytes: pair_bytes,
        pair_count: pair_bytes >> 3,
    }
}

/// Checked extent test: `base + count * stride` inside
/// `len`, with every step checked.
fn extent_fits(base: u64, count: u32, stride: u64, len: usize) -> bool {
    match u64::from(count)
        .checked_mul(stride)
        .and_then(|span| base.checked_add(span))
    {
        Some(end) => end <= len as u64,
        None => false,
    }
}

/// Stage-1 descriptor validation: the directory must be
/// self-consistent and every table it names must fit
/// the supplied files. This is the acceptance test a
/// signature candidate must pass before a full decode.
fn directory_fits(dir: &DescriptorDirectory, global: &[u8], startup: &[u8]) -> bool {
    if dir.image_count == 0 || dir.image_count > IMAGES_MAX {
        return false;
    }
    if dir.image_count != dir.assembly_count {
        return false;
    }
    let method_count = dir.method_table_bytes / 30;
    if method_count == 0 || method_count > METHODS_MAX {
        return false;
    }
    if s32(dir.string_blob_offset) < 0 || s32(dir.method_table_offset) < 0 {
        return false;
    }
    extent_fits(
        GLOBAL_BASE + u64::from(dir.string_blob_offset),
        1,
        1,
        global.len(),
    ) && extent_fits(
        GLOBAL_BASE + u64::from(dir.method_table_offset),
        method_count,
        30,
        global.len(),
    ) && extent_fits(
        u64::from(dir.image_table_startup_offset),
        dir.image_count,
        40,
        startup.len(),
    ) && extent_fits(
        u64::from(dir.assembly_a_offset),
        dir.assembly_count,
        16,
        startup.len(),
    ) && extent_fits(
        u64::from(dir.assembly_b_offset),
        dir.assembly_count,
        44,
        startup.len(),
    ) && extent_fits(
        u64::from(dir.pair_table_offset),
        dir.pair_count,
        8,
        startup.len(),
    )
}

/// The decode context: the two metadata files plus the
/// located directory.
struct Tables<'a> {
    global: &'a [u8],
    startup: &'a [u8],
    dir: DescriptorDirectory,
}

impl Tables<'_> {
    fn global_base(&self, offset: u32) -> usize {
        (GLOBAL_BASE + u64::from(offset)) as usize
    }

    /// Decode one string by id (M5 §P2): the id carries
    /// its length in the top byte and its blob offset in
    /// the low 24 bits; the bytes sit under a seeded XOR
    /// keystream. An out-of-file id is a loud failure.
    fn string(&self, id: u32) -> Result<String, FathomError> {
        let len = (id >> 24) as usize;
        if len == 0 {
            return Ok(String::new());
        }
        let offset = u64::from(id & 0x00FF_FFFF);
        let base = self.global_base(self.dir.string_blob_offset) as u64 + offset;
        let words = len.div_ceil(8) as u64;
        let end = base.checked_add(words * 8).ok_or_else(|| {
            integrity(format!(
                "packed_il2cpp: string_id_range: id 0x{id:08x} overruns the global blob"
            ))
        })?;
        if end > self.global.len() as u64 {
            return Err(integrity(format!(
                "packed_il2cpp: string_id_range: id 0x{id:08x} overruns the global blob"
            )));
        }
        let seed = STR_SEED_XOR ^ STR_SEED_A.wrapping_add(STR_SEED_B.wrapping_mul(offset));
        let mut plain = Vec::with_capacity(len);
        for j in 0..words {
            let key = seed.wrapping_add(j.wrapping_mul(STR_WORD_STEP));
            let cipher = rd_u64(self.global, (base + j * 8) as usize).ok_or_else(|| {
                integrity(format!(
                    "packed_il2cpp: string_id_range: id 0x{id:08x} overruns the global blob"
                ))
            })?;
            let bytes = (cipher ^ key).to_le_bytes();
            let take = (len - plain.len()).min(8);
            plain.extend_from_slice(&bytes[..take]);
        }
        Ok(String::from_utf8_lossy(&plain).into_owned())
    }

    /// The per-index image keystream's K value (M5 §P2).
    fn image_key(index: u32) -> u32 {
        let t1 = u64::from(index).wrapping_mul(IMG_IDX_MUL) ^ IMG_T1_XOR;
        let t2 = t1.wrapping_mul(IMG_T2_MUL);
        ((t2 >> 12) as u32).wrapping_mul(IMG_K_MUL)
    }

    /// Decode and validate the image table. Identities
    /// enforced: assembly_index == index for every
    /// record; type ranges contiguous from zero (each
    /// image starts where the previous ended), ending at
    /// or before the type table's element count.
    fn images(&self) -> Result<Vec<ImageRecord>, FathomError> {
        let type_total = self.dir.type_table_bytes / 80;
        let base = self.dir.image_table_startup_offset as usize;
        let mut images = Vec::with_capacity(self.dir.image_count as usize);
        let mut partition_end: u32 = 0;
        for i in 0..self.dir.image_count {
            let off = base + (i as usize) * 40;
            let mut s = [0u32; 10];
            for (j, slot) in s.iter_mut().enumerate() {
                *slot = rd_u32(self.startup, off + j * 4).ok_or_else(|| {
                    FathomError::new(
                        ErrorCode::Truncated,
                        format!("packed_il2cpp: image record {i} overruns the startup file"),
                    )
                })?;
            }
            let k = Self::image_key(i);
            let k2 = k.wrapping_add(IMG_K2_ADD);
            let record = ImageRecord {
                index: i,
                name_id: s[9].wrapping_sub(k).wrapping_add(IMG_NAME_ADD),
                name: String::new(),
                type_start: s[8].wrapping_sub(k).wrapping_add(IMG_TYPE_START_ADD),
                type_count: s[6].wrapping_sub(k).wrapping_add(IMG_TYPE_COUNT_ADD),
                assembly_index: s32((s[3] ^ IMG_ASM_XOR).wrapping_sub(k2)),
                f_1c: s[5].wrapping_sub(k).wrapping_add(IMG_F1C_ADD),
                f_3c: s[7].wrapping_sub(k).wrapping_add(IMG_F3C_ADD),
                f_40: s[1].wrapping_sub(k).wrapping_add(IMG_F40_ADD),
                f_28: (s[2] ^ IMG_F28_XOR).wrapping_sub(k2),
            };
            if record.assembly_index != i as i32 {
                return Err(integrity(format!(
                    "packed_il2cpp: image_assembly_identity: image {} assembly_index {} != index",
                    i, record.assembly_index
                )));
            }
            if record.type_start != partition_end {
                return Err(integrity(format!(
                    "packed_il2cpp: image_type_partition: image {i} type_start {} != partition end {partition_end}",
                    record.type_start
                )));
            }
            match record.type_start.checked_add(record.type_count) {
                Some(end) if end <= type_total => partition_end = end,
                _ => {
                    return Err(integrity(format!(
                        "packed_il2cpp: image_type_partition: image {i} type range exceeds the type table"
                    )));
                }
            }
            images.push(record);
        }
        for image in &mut images {
            image.name = self.string(image.name_id)?;
        }
        Ok(images)
    }

    /// Decode the assembly table from both packed
    /// sources (M5 §P2). Source A's image_index identity
    /// is observed into the facts, not enforced — the
    /// specification establishes the field's meaning, and
    /// the proven instance satisfies it 175/175.
    fn assemblies(&self, facts: &mut ValidationFacts) -> Result<Vec<AssemblyRecord>, FathomError> {
        let mut out = Vec::with_capacity(self.dir.assembly_count as usize);
        for i in 0..self.dir.assembly_count {
            let idx = i as usize;
            let aoff = self.dir.assembly_a_offset as usize + idx * 16;
            let mut a = [0u32; 4];
            for (j, slot) in a.iter_mut().enumerate() {
                *slot = rd_u32(self.startup, aoff + j * 4).ok_or_else(|| {
                    FathomError::new(
                        ErrorCode::Truncated,
                        format!("packed_il2cpp: assembly record {i} overruns the startup file"),
                    )
                })?;
            }
            let ca = (((((u64::from(i)).wrapping_mul(ASM_A_MUL)) >> 17) as u32)
                .wrapping_add(ASM_A_ADD))
                ^ ASM_A_XOR;
            let image_index = s32(a[1].wrapping_sub(ca).wrapping_add(ASM_A_IMG_ADD));
            if image_index == i as i32 {
                facts.assembly_image_index_self += 1;
            }
            let boff = self.dir.assembly_b_offset as usize + idx * 44;
            let kb = ((((u64::from(i)).wrapping_mul(ASM_B_MUL)) >> 10) as u32 ^ ASM_B_XOR)
                .wrapping_mul(ASM_B_KMUL);
            let mut stage1 = [0u32; 11];
            for (j, slot) in stage1.iter_mut().enumerate() {
                let stored = rd_u32(self.startup, boff + j * 4).ok_or_else(|| {
                    FathomError::new(
                        ErrorCode::Truncated,
                        format!(
                            "packed_il2cpp: assembly record {i} (44 B source) overruns the startup file"
                        ),
                    )
                })?;
                *slot = stored ^ kb;
            }
            out.push(AssemblyRecord {
                index: i,
                image_index,
                f0: (a[0] ^ ASM_A_F0_XOR)
                    .wrapping_sub(ca)
                    .wrapping_add(ASM_A_F0_ADD),
                f8: a[2].wrapping_sub(ca).wrapping_add(ASM_A_F8_ADD),
                fc: (a[3] ^ ASM_A_FC_XOR1).wrapping_sub(ca) ^ ASM_A_FC_XOR2,
                b_stage1_dwords: stage1,
            });
        }
        Ok(out)
    }

    /// Decode and validate the method table (stored
    /// plain, M5 §P2). Identities enforced: every token
    /// in the MethodDef row range; every declaring type
    /// inside the image partition; the (image, token)
    /// key space a bijection.
    fn methods(&self, images: &[ImageRecord]) -> Result<Vec<MethodRecord>, FathomError> {
        let partition_end = images
            .last()
            .map_or(0, |image| image.type_start + image.type_count);
        let mut owner: Vec<u32> = vec![0; partition_end as usize];
        for image in images {
            for t in image.type_start..image.type_start + image.type_count {
                owner[t as usize] = image.index;
            }
        }
        let count = self.dir.method_table_bytes / 30;
        let base = self.global_base(self.dir.method_table_offset);
        let mut seen: HashSet<(u32, u32)> = HashSet::with_capacity(count as usize);
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count {
            let off = base + (i as usize) * 30;
            let rd = |shift: usize| {
                rd_u32(self.global, off + shift).ok_or_else(|| {
                    FathomError::new(
                        ErrorCode::Truncated,
                        format!("packed_il2cpp: method record {i} overruns the global blob"),
                    )
                })
            };
            let type_index = rd(8)?;
            if type_index >= partition_end {
                return Err(integrity(format!(
                    "packed_il2cpp: method_type_partition: method {i} declaring type {type_index} outside the partition"
                )));
            }
            let image_index = owner[type_index as usize];
            let token = rd(16)?;
            if !(0x0600_0000..=0x06FF_FFFF).contains(&token) {
                return Err(integrity(format!(
                    "packed_il2cpp: method_token_range: method {i} token 0x{token:08x} outside the MethodDef row range"
                )));
            }
            if !seen.insert((image_index, token)) {
                return Err(integrity(format!(
                    "packed_il2cpp: method_token_bijection: duplicate (image, token) key at method {i}"
                )));
            }
            let name_id = rd(4)?;
            let tail_bytes = self.global.get(off + 20..off + 30).ok_or_else(|| {
                FathomError::new(
                    ErrorCode::Truncated,
                    format!("packed_il2cpp: method record {i} overruns the global blob"),
                )
            })?;
            out.push(MethodRecord {
                index: i,
                type_index,
                image: images[image_index as usize].name.clone(),
                token,
                name_id,
                name: self.string(name_id)?,
                f0: rd(0)?,
                f12: rd(12)?,
                tail: hex_bytes(tail_bytes),
            });
        }
        Ok(out)
    }

    /// Characterise the startup pair table in place.
    fn pairs(&self) -> PairSummary {
        let base = self.dir.pair_table_offset as usize;
        let method_count = self.dir.method_table_bytes / 30;
        let mut in_range: u32 = 0;
        for i in 0..self.dir.pair_count {
            if let Some(first) = rd_u32(self.startup, base + (i as usize) * 8)
                && first < method_count
            {
                in_range += 1;
            }
        }
        PairSummary {
            count: self.dir.pair_count,
            first_dword_in_range: in_range,
        }
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Run a full decode against one located directory,
/// enforcing every identity.
fn decode_with(
    dir: DescriptorDirectory,
    global: &[u8],
    startup: &[u8],
) -> Result<Decoded, FathomError> {
    let tables = Tables {
        global,
        startup,
        dir,
    };
    let images = tables.images()?;
    let mut facts = ValidationFacts {
        assembly_image_index_self: 0,
        type_table_elements: tables.dir.type_table_bytes / 80,
        type_partition_end: images
            .last()
            .map_or(0, |image| image.type_start + image.type_count),
    };
    let assemblies = tables.assemblies(&mut facts)?;
    let methods = tables.methods(&images)?;
    let pairs = tables.pairs();
    Ok(Decoded {
        descriptor: tables.dir.clone(),
        images,
        assemblies,
        methods,
        pairs,
        facts,
    })
}

/// Try one signature candidate: read its 105 dwords,
/// deobfuscate the directory, and run the full decode
/// when the directory fits the supplied files. Returns
/// None when the candidate is not a descriptor at all
/// (directory inconsistent with the files); a directory
/// that fits but fails an identity surfaces its decode
/// error, so a corrupted input is refused by the name
/// of the check it broke, not by a generic absence.
fn try_candidate(
    dll: &[u8],
    sections: &[Section],
    rva: u32,
    global: &[u8],
    startup: &[u8],
) -> Option<Result<Decoded, FathomError>> {
    let bytes = rva_bytes(dll, sections, rva, DESCRIPTOR_DWORDS * 4).ok()?;
    if bytes.len() < DESCRIPTOR_BYTES_MIN {
        return None;
    }
    let mut d = [0u32; DESCRIPTOR_DWORDS];
    for (j, slot) in d.iter_mut().enumerate() {
        *slot = rd_u32(bytes, j * 4)?;
    }
    let dir = build_directory(rva, &d);
    if !directory_fits(&dir, global, startup) {
        return None;
    }
    Some(decode_with(dir, global, startup))
}

/// Decode packed IL2CPP metadata from its three
/// artefacts. The descriptor is located by signature
/// (the format magic `MHY\0` + zero dword at a 4-byte
/// boundary in a PE section) and accepted only when the
/// full decode under it passes every identity; zero or
/// multiple accepting candidates is a loud failure.
pub fn decode(dll: &[u8], global: &[u8], startup: &[u8]) -> Result<Decoded, FathomError> {
    for (name, bytes) in [
        ("GameAssembly PE", dll),
        ("global metadata", global),
        ("startup metadata", startup),
    ] {
        if bytes.len() > INPUT_BYTES_MAX {
            return Err(FathomError::new(
                ErrorCode::ResourceConstraint,
                format!(
                    "packed_il2cpp: {name} input of {} bytes exceeds the {} byte cap",
                    bytes.len(),
                    INPUT_BYTES_MAX
                ),
            ));
        }
    }
    if global.get(0..4) != Some(b"MHY\0".as_slice()) {
        return Err(unsupported(
            "packed_il2cpp: global metadata lacks the MHY magic".to_string(),
        ));
    }
    let sections = parse_sections(dll)?;
    let mut accepted: Vec<Decoded> = Vec::new();
    let mut first_failure: Option<FathomError> = None;
    for section in &sections {
        let raw = match dll.get(
            section.raw_ptr as usize
                ..(section.raw_ptr as usize).saturating_add(section.raw_size as usize),
        ) {
            Some(raw) => raw,
            None => continue,
        };
        let mut off = 0usize;
        while off + 8 <= raw.len() {
            if raw[off..off + 4] == *b"MHY\0" && raw[off + 4..off + 8] == [0, 0, 0, 0] {
                let rva = section.vaddr + off as u32;
                match try_candidate(dll, &sections, rva, global, startup) {
                    Some(Ok(decoded)) => accepted.push(decoded),
                    Some(Err(e)) => {
                        first_failure.get_or_insert(e);
                    }
                    None => {}
                }
            }
            off += 4;
        }
    }
    if accepted.len() > 1 {
        return Err(integrity(format!(
            "packed_il2cpp: descriptor_location: {} descriptor candidates passed validation; refusing to choose",
            accepted.len()
        )));
    }
    if let Some(decoded) = accepted.into_iter().next() {
        return Ok(decoded);
    }
    if let Some(failure) = first_failure {
        return Err(failure);
    }
    Err(unsupported(
        "packed_il2cpp: no descriptor candidate in the PE passed the format's self-validation"
            .to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(buf: &mut [u8], off: usize, value: u32) {
        buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Forward-encode one string into a synthetic global
    /// blob (the exact inverse of `Tables::string`).
    fn encode_string(global: &mut [u8], str_base: usize, offset: u32, text: &str) -> u32 {
        let bytes = text.as_bytes();
        let seed =
            STR_SEED_XOR ^ STR_SEED_A.wrapping_add(STR_SEED_B.wrapping_mul(u64::from(offset)));
        for (j, chunk) in bytes.chunks(8).enumerate() {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            let key = seed.wrapping_add((j as u64).wrapping_mul(STR_WORD_STEP));
            let cipher = u64::from_le_bytes(word) ^ key;
            let at = str_base + offset as usize + j * 8;
            global[at..at + 8].copy_from_slice(&cipher.to_le_bytes());
        }
        ((bytes.len() as u32) << 24) | offset
    }

    #[test]
    fn image_key_matches_reference_vectors() {
        // Anchors computed by the M5 reference decoder
        // (zzz_m5_decode.py, Decoder._k) — an independent
        // implementation of the same specification.
        assert_eq!(Tables::image_key(0), 0x146E_144E);
        assert_eq!(Tables::image_key(1), 0x6F42_B60A);
        assert_eq!(Tables::image_key(2), 0x9A2F_35B0);
        assert_eq!(Tables::image_key(999), 0xB34D_099C);
        assert_eq!(Tables::image_key(174), 0xCBAD_9944);
    }

    #[test]
    fn directory_deobfuscation_matches_m5_record() {
        // Stored dwords inverted from the recovered
        // directory the M5 record §P2/§P3 publishes for
        // the proven instance.
        let mut d = [0u32; DESCRIPTOR_DWORDS];
        d[0x108 / 4] = 16664 ^ STR_OFF_XOR;
        d[0x158 / 4] = 14_434_192 ^ METHOD_OFF_XOR;
        d[0x48 / 4] = 26_674_052 ^ METHOD_BYTES_XOR;
        d[0xC4 / 4] = 8_068_889 ^ TYPE_BYTES_XOR;
        d[0x154 / 4] = 11_319_950 ^ FIELD_BYTES_XOR;
        d[0x7C / 4] = 7002 ^ IMAGE_BYTES_XOR;
        d[0x114 / 4] = (175u32 << 4).wrapping_sub(ASM_COUNT_ADD);
        d[0xF4 / 4] = 0u32.wrapping_sub(IMAGE_OFF_ADD);
        d[0xF0 / 4] = 0x0013_56A4 ^ ASM_A_OFF_XOR;
        d[0x160 / 4] = 0x0010_7600u32.wrapping_sub(ASM_B_OFF_ADD);
        d[0x120 / 4] = 1_270_164u32.wrapping_sub(PAIR_OFF_ADD);
        d[0x30 / 4] = 5_367_736u32.wrapping_sub(PAIR_BYTES_ADD);
        let dir = build_directory(0x291_5748, &d);
        assert_eq!(dir.string_blob_offset, 16664);
        assert_eq!(dir.method_table_offset, 14_434_192);
        assert_eq!(dir.method_table_bytes, 26_674_052);
        assert_eq!(dir.type_table_bytes, 8_068_889);
        assert_eq!(dir.field_table_bytes, 11_319_950);
        assert_eq!(dir.image_table_bytes, 7002);
        assert_eq!(dir.image_count, 175);
        assert_eq!(dir.assembly_count, 175);
        assert_eq!(dir.image_table_startup_offset, 0);
        assert_eq!(dir.assembly_a_offset, 0x0013_56A4);
        assert_eq!(dir.assembly_b_offset, 0x0010_7600);
        assert_eq!(dir.pair_table_offset, 1_270_164);
        assert_eq!(dir.pair_table_bytes, 5_367_736);
        assert_eq!(dir.pair_count, 670_967);
    }

    struct Fixture {
        dll: Vec<u8>,
        global: Vec<u8>,
        startup: Vec<u8>,
    }

    /// A complete synthetic instance of the format: two
    /// images, two types, three methods, two assemblies,
    /// two pairs — every table forward-encoded from
    /// chosen semantic values.
    fn build_fixture() -> Fixture {
        let str_off = 4096u32;
        let method_off = 8192u32;
        let mut global = vec![0u8; 0x198 + 8192 + 90 + 64];
        global[0..4].copy_from_slice(b"MHY\0");
        let str_base = 0x198 + str_off as usize;
        let id_zero = encode_string(&mut global, str_base, 0, "Zero.dll");
        let id_one = encode_string(&mut global, str_base, 16, "One.dll");
        let id_alpha = encode_string(&mut global, str_base, 32, "Alpha");
        let id_beta = encode_string(&mut global, str_base, 48, "Beta");
        let id_gamma = encode_string(&mut global, str_base, 64, "GammaLongName");
        let mbase = 0x198 + method_off as usize;
        let methods: [(u32, u32, u32, u32, u32, [u8; 10]); 3] = [
            (
                0x1111_1111,
                id_alpha,
                0,
                0x2222_2222,
                0x0600_0001,
                [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            ),
            (0x3333_3333, id_beta, 1, 0x4444_4444, 0x0600_0001, [0; 10]),
            (0x5555_5555, id_gamma, 1, 0x6666_6666, 0x0600_0002, [9; 10]),
        ];
        for (i, (f0, nid, ty, f12, tok, tail)) in methods.iter().enumerate() {
            let off = mbase + i * 30;
            put_u32(&mut global, off, *f0);
            put_u32(&mut global, off + 4, *nid);
            put_u32(&mut global, off + 8, *ty);
            put_u32(&mut global, off + 12, *f12);
            put_u32(&mut global, off + 16, *tok);
            global[off + 20..off + 30].copy_from_slice(tail);
        }
        let mut startup = vec![0u8; 1024];
        let image_specs: [(u32, u32, u32, u32, u32, u32, u32); 2] = [
            (
                id_zero,
                0,
                1,
                0xAAAA_0001,
                0xBBBB_0002,
                0xCCCC_0003,
                0xDDDD_0004,
            ),
            (
                id_one,
                1,
                1,
                0xAAAA_0011,
                0xBBBB_0012,
                0xCCCC_0013,
                0xDDDD_0014,
            ),
        ];
        for (i, (nid, ts, tc, f1c, f3c, f40, f28)) in image_specs.iter().enumerate() {
            let k = Tables::image_key(i as u32);
            let k2 = k.wrapping_add(IMG_K2_ADD);
            let off = i * 40;
            put_u32(&mut startup, off, 0xDEAD_BEEF);
            put_u32(
                &mut startup,
                off + 4,
                f40.wrapping_add(k).wrapping_sub(IMG_F40_ADD),
            );
            put_u32(&mut startup, off + 8, f28.wrapping_add(k2) ^ IMG_F28_XOR);
            put_u32(
                &mut startup,
                off + 12,
                (i as u32).wrapping_add(k2) ^ IMG_ASM_XOR,
            );
            put_u32(&mut startup, off + 16, 0x1234_5678);
            put_u32(
                &mut startup,
                off + 20,
                f1c.wrapping_add(k).wrapping_sub(IMG_F1C_ADD),
            );
            put_u32(
                &mut startup,
                off + 24,
                tc.wrapping_add(k).wrapping_sub(IMG_TYPE_COUNT_ADD),
            );
            put_u32(
                &mut startup,
                off + 28,
                f3c.wrapping_add(k).wrapping_sub(IMG_F3C_ADD),
            );
            put_u32(
                &mut startup,
                off + 32,
                ts.wrapping_add(k).wrapping_sub(IMG_TYPE_START_ADD),
            );
            put_u32(
                &mut startup,
                off + 36,
                nid.wrapping_add(k).wrapping_sub(IMG_NAME_ADD),
            );
        }
        for i in 0..2u32 {
            let ca = ((((u64::from(i)).wrapping_mul(ASM_A_MUL)) >> 17) as u32)
                .wrapping_add(ASM_A_ADD)
                ^ ASM_A_XOR;
            let off = 128 + (i as usize) * 16;
            let f0 = 0xF000_0000 + i;
            let f8 = 0xF800_0000 + i;
            let fc = 0xFC00_0000 + i;
            put_u32(
                &mut startup,
                off,
                (f0.wrapping_sub(ASM_A_F0_ADD).wrapping_add(ca)) ^ ASM_A_F0_XOR,
            );
            put_u32(
                &mut startup,
                off + 4,
                i.wrapping_add(ca).wrapping_sub(ASM_A_IMG_ADD),
            );
            put_u32(
                &mut startup,
                off + 8,
                f8.wrapping_add(ca).wrapping_sub(ASM_A_F8_ADD),
            );
            put_u32(
                &mut startup,
                off + 12,
                ((fc ^ ASM_A_FC_XOR2).wrapping_add(ca)) ^ ASM_A_FC_XOR1,
            );
            let kb = ((((u64::from(i)).wrapping_mul(ASM_B_MUL)) >> 10) as u32 ^ ASM_B_XOR)
                .wrapping_mul(ASM_B_KMUL);
            let boff = 256 + (i as usize) * 44;
            for j in 0..11u32 {
                let stage1 = 0xA500_0000 + i * 0x100 + j;
                put_u32(&mut startup, boff + (j as usize) * 4, stage1 ^ kb);
            }
        }
        put_u32(&mut startup, 512, 0);
        put_u32(&mut startup, 516, 111);
        put_u32(&mut startup, 520, 2);
        put_u32(&mut startup, 524, 222);
        let mut d = [0u32; DESCRIPTOR_DWORDS];
        d[0] = 0x0059_484D;
        d[0x108 / 4] = str_off ^ STR_OFF_XOR;
        d[0x158 / 4] = method_off ^ METHOD_OFF_XOR;
        d[0x48 / 4] = 90 ^ METHOD_BYTES_XOR;
        d[0xC4 / 4] = 160 ^ TYPE_BYTES_XOR;
        d[0x154 / 4] = 24 ^ FIELD_BYTES_XOR;
        d[0x7C / 4] = 80 ^ IMAGE_BYTES_XOR;
        d[0x114 / 4] = (2u32 << 4).wrapping_sub(ASM_COUNT_ADD);
        d[0xF4 / 4] = 0u32.wrapping_sub(IMAGE_OFF_ADD);
        d[0xF0 / 4] = 128 ^ ASM_A_OFF_XOR;
        d[0x160 / 4] = 256u32.wrapping_sub(ASM_B_OFF_ADD);
        d[0x120 / 4] = 512u32.wrapping_sub(PAIR_OFF_ADD);
        d[0x30 / 4] = 16u32.wrapping_sub(PAIR_BYTES_ADD);
        let mut dll = vec![0u8; 0x200 + DESCRIPTOR_DWORDS * 4];
        dll[0..2].copy_from_slice(b"MZ");
        put_u32(&mut dll, 0x3C, 0x80);
        dll[0x80..0x84].copy_from_slice(b"PE\0\0");
        dll[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        dll[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        let secoff = 0x80 + 24 + 0xF0;
        dll[secoff..secoff + 8].copy_from_slice(b".data\0\0\0");
        put_u32(&mut dll, secoff + 8, 0x1000);
        put_u32(&mut dll, secoff + 12, 0x1000);
        put_u32(&mut dll, secoff + 16, (DESCRIPTOR_DWORDS * 4) as u32);
        put_u32(&mut dll, secoff + 20, 0x200);
        for (j, value) in d.iter().enumerate() {
            put_u32(&mut dll, 0x200 + j * 4, *value);
        }
        Fixture {
            dll,
            global,
            startup,
        }
    }

    #[test]
    fn synthetic_instance_decodes_exactly() {
        let fixture = build_fixture();
        let decoded = decode(&fixture.dll, &fixture.global, &fixture.startup)
            .expect("synthetic instance must decode");
        assert_eq!(decoded.descriptor.descriptor_rva, 0x1000);
        assert_eq!(decoded.images.len(), 2);
        assert_eq!(decoded.images[0].name, "Zero.dll");
        assert_eq!(decoded.images[1].name, "One.dll");
        assert_eq!(decoded.images[0].f_1c, 0xAAAA_0001);
        assert_eq!(decoded.images[0].f_3c, 0xBBBB_0002);
        assert_eq!(decoded.images[0].f_40, 0xCCCC_0003);
        assert_eq!(decoded.images[0].f_28, 0xDDDD_0004);
        assert_eq!(decoded.images[1].type_start, 1);
        assert_eq!(decoded.methods.len(), 3);
        assert_eq!(decoded.methods[0].name, "Alpha");
        assert_eq!(decoded.methods[0].image, "Zero.dll");
        assert_eq!(decoded.methods[1].name, "Beta");
        assert_eq!(decoded.methods[2].name, "GammaLongName");
        assert_eq!(decoded.methods[2].image, "One.dll");
        assert_eq!(decoded.methods[0].tail, "0102030405060708090a");
        assert_eq!(decoded.assemblies.len(), 2);
        assert_eq!(decoded.assemblies[1].image_index, 1);
        assert_eq!(decoded.assemblies[0].f0, 0xF000_0000);
        assert_eq!(decoded.assemblies[1].fc, 0xFC00_0001);
        assert_eq!(decoded.assemblies[0].b_stage1_dwords[7], 0xA500_0007);
        assert_eq!(decoded.facts.assembly_image_index_self, 2);
        assert_eq!(decoded.pairs.count, 2);
        assert_eq!(decoded.pairs.first_dword_in_range, 2);
    }

    #[test]
    fn corrupted_image_record_fails_with_named_error() {
        let mut fixture = build_fixture();
        // One byte in image record 0's assembly-index
        // dword (S[3]) — the M5 record's own example of
        // descriptor-relevant corruption.
        fixture.startup[12] ^= 0x01;
        let err = decode(&fixture.dll, &fixture.global, &fixture.startup)
            .expect_err("corrupted input must fail loudly");
        assert_eq!(err.code, ErrorCode::ArtifactIntegrityMismatch);
        assert!(
            err.message.contains("image_assembly_identity"),
            "error names the failed identity: {}",
            err.message
        );
    }

    #[test]
    fn missing_magic_fails() {
        let mut fixture = build_fixture();
        fixture.global[0] = b'X';
        let err = decode(&fixture.dll, &fixture.global, &fixture.startup)
            .expect_err("a non-MHY global blob must be refused");
        assert_eq!(err.code, ErrorCode::UnsupportedTarget);
    }

    /// Seat validation, env-gated: with
    /// FATHOM_PACKED_IL2CPP_SEAT naming the game root
    /// directory of the proven instance, this test runs
    /// the brief's acceptance — exact M5 counts, the
    /// ground-truth join, and (when
    /// FATHOM_PACKED_IL2CPP_REFERENCE names the M5
    /// decoder's output) a full field comparison against
    /// the reference decode. Unset, it returns at once
    /// and the standing battery is unaffected.
    #[test]
    fn seat_validation_when_configured() {
        let Ok(root) = std::env::var("FATHOM_PACKED_IL2CPP_SEAT") else {
            return;
        };
        let root = std::path::Path::new(&root);
        let read = |rel: &str| {
            std::fs::read(root.join(rel)).unwrap_or_else(|e| panic!("seat artefact {rel}: {e}"))
        };
        let dll = read("GameAssembly.dll");
        let global = read("ZenlessZoneZero_Data/il2cpp_data/Metadata/global-metadata.dat");
        let startup = read("ZenlessZoneZero_Data/il2cpp_data/Metadata/startup-metadata.dat");
        let decoded = decode(&dll, &global, &startup).expect("seat decode must succeed");
        assert_eq!(decoded.images.len(), 175);
        assert_eq!(decoded.assemblies.len(), 175);
        assert_eq!(decoded.methods.len(), 889_135);
        assert_eq!(decoded.pairs.count, 670_967);
        assert_eq!(decoded.facts.assembly_image_index_self, 175);
        let heads_path = std::env::var("FATHOM_PACKED_IL2CPP_HEADS")
            .expect("FATHOM_PACKED_IL2CPP_HEADS must accompany the seat variable");
        let heads: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&heads_path).expect("heads.json readable"))
                .expect("heads.json parses");
        let mut keys: HashSet<(&str, u32)> = HashSet::with_capacity(decoded.methods.len());
        for method in &decoded.methods {
            keys.insert((method.image.as_str(), method.token));
        }
        let (mut total, mut resolved) = (0u64, 0u64);
        for entry in heads["records_detail"].as_array().expect("records_detail") {
            let Some(pb) = entry.get("ptr_b").filter(|v| !v.is_null()) else {
                continue;
            };
            let image = entry["name"].as_str().expect("record name");
            for token in pb["tokens"].as_array().expect("tokens") {
                total += 1;
                let token = u32::from_str_radix(
                    token
                        .as_str()
                        .expect("token string")
                        .trim_start_matches("0x"),
                    16,
                )
                .expect("token hex");
                if keys.contains(&(image, token)) {
                    resolved += 1;
                }
            }
        }
        assert_eq!((total, resolved), (53_543, 53_541));
        if let Ok(reference_path) = std::env::var("FATHOM_PACKED_IL2CPP_REFERENCE") {
            let reference: serde_json::Value = serde_json::from_slice(
                &std::fs::read(&reference_path).expect("reference readable"),
            )
            .expect("reference parses");
            let ref_images = reference["images"].as_array().expect("reference images");
            assert_eq!(ref_images.len(), decoded.images.len());
            for (mine, theirs) in decoded.images.iter().zip(ref_images) {
                assert_eq!(mine.name, theirs["name"].as_str().expect("ref image name"));
                assert_eq!(
                    u64::from(mine.type_start),
                    theirs["type_start"].as_u64().expect("ref type_start")
                );
                assert_eq!(
                    u64::from(mine.type_count),
                    theirs["type_count"].as_u64().expect("ref type_count")
                );
            }
            let ref_methods = reference["methods"].as_array().expect("reference methods");
            assert_eq!(ref_methods.len(), decoded.methods.len());
            for (mine, theirs) in decoded.methods.iter().zip(ref_methods) {
                assert_eq!(mine.name, theirs["name"].as_str().expect("ref method name"));
                assert_eq!(
                    mine.image,
                    theirs["image"].as_str().expect("ref method image")
                );
                assert_eq!(
                    u64::from(mine.token),
                    theirs["token"].as_u64().expect("ref token")
                );
                assert_eq!(
                    u64::from(mine.type_index),
                    theirs["type_index"].as_u64().expect("ref type_index")
                );
            }
        }
    }
}
