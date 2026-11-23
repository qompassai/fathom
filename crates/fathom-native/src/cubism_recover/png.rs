//! Minimal PNG encoder for recovered textures: 8-bit RGBA,
//! filter type 0 on every row, one zlib IDAT. Written from the
//! PNG specification (W3C PNG, chunks IHDR / IDAT / IEND, CRC-32
//! over type + data); no PNG dependency is added to the crate.
//! Output is deterministic for identical pixels.

use std::io::Write;

use flate2::Compression;
use flate2::Crc;
use flate2::write::ZlibEncoder;

const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) -> Result<(), String> {
    let len = u32::try_from(data.len()).map_err(|_| "PNG chunk over 4 GiB".to_string())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = Crc::new();
    crc.update(kind);
    crc.update(data);
    out.extend_from_slice(&crc.sum().to_be_bytes());
    Ok(())
}

/// Encode `rgba` (row 0 = top row) as a PNG.
pub(super) fn encode_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 {
        return Err("PNG dimensions must be non-zero".to_string());
    }
    let row = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| "PNG row size overflows".to_string())?;
    let expected = row
        .checked_mul(height as usize)
        .ok_or_else(|| "PNG image size overflows".to_string())?;
    if rgba.len() != expected {
        return Err(format!(
            "PNG pixel buffer is {} bytes, expected {expected}",
            rgba.len()
        ));
    }
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // depth 8, RGBA, deflate, filter 0, no interlace
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    for line in rgba.chunks_exact(row) {
        encoder
            .write_all(&[0])
            .and_then(|()| encoder.write_all(line))
            .map_err(|error| format!("PNG deflate failed: {error}"))?;
    }
    let idat = encoder
        .finish()
        .map_err(|error| format!("PNG deflate failed: {error}"))?;
    let mut out = Vec::with_capacity(idat.len() + 64);
    out.extend_from_slice(&SIGNATURE);
    chunk(&mut out, b"IHDR", &ihdr)?;
    chunk(&mut out, b"IDAT", &idat)?;
    chunk(&mut out, b"IEND", &[])?;
    Ok(out)
}

/// Flip an RGBA buffer vertically (Unity stores row 0 as the
/// bottom row; the D-1654 codec record pins the flip).
pub(super) fn flip_vertical(rgba: &[u8], width: u32, height: u32) -> Vec<u8> {
    let row = width as usize * 4;
    let mut out = Vec::with_capacity(rgba.len());
    for line in rgba.chunks_exact(row).rev() {
        out.extend_from_slice(line);
    }
    debug_assert_eq!(out.len(), row * height as usize);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::ZlibDecoder;
    use std::io::Read;

    #[test]
    fn validation_png_roundtrip_structure() {
        let rgba: Vec<u8> = (0..2 * 3 * 4).map(|i| i as u8).collect();
        let png = encode_rgba(2, 3, &rgba).unwrap();
        assert_eq!(&png[..8], &SIGNATURE);
        assert_eq!(&png[12..16], b"IHDR");
        // IDAT payload inflates to filter byte + row per line.
        let idat_len = u32::from_be_bytes(png[33..37].try_into().unwrap()) as usize;
        assert_eq!(&png[37..41], b"IDAT");
        let mut raw = Vec::new();
        ZlibDecoder::new(&png[41..41 + idat_len])
            .read_to_end(&mut raw)
            .unwrap();
        assert_eq!(raw.len(), 3 * (1 + 8));
        assert_eq!(&raw[1..9], &rgba[..8]);
        assert!(png.ends_with(&[0xAE, 0x42, 0x60, 0x82])); // IEND CRC
    }

    #[test]
    fn validation_flip_vertical_reverses_rows() {
        let rgba = [1, 1, 1, 1, 2, 2, 2, 2];
        assert_eq!(flip_vertical(&rgba, 1, 2), vec![2, 2, 2, 2, 1, 1, 1, 1]);
    }

    #[test]
    fn adversarial_png_wrong_buffer_size_refused() {
        assert!(encode_rgba(2, 2, &[0; 15]).is_err());
        assert!(encode_rgba(0, 2, &[]).is_err());
    }
}
