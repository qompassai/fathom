//! Calibration harness for the VP9 tile-prefix repair rung.
//! Modes:
//!   vp9_calib strip  <in.ivf> <out.ivf>   remove tile_size prefixes
//!   vp9_calib probe  <in.ivf>            print per-frame header facts
//!   vp9_calib repair <in.ivf> <out.ivf>   run repair_ivf, print outcomes
use fathom_native::vp9::{parse_uncompressed_header, repair_ivf, Probs, Vp9Stream};

fn read_ivf_frames(data: &[u8]) -> Vec<(u64, &[u8])> {
    assert_eq!(&data[0..4], b"DKIF");
    let hdr = u16::from_le_bytes([data[6], data[7]]) as usize;
    let mut out = Vec::new();
    let mut off = hdr;
    while off < data.len() {
        let size =
            u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        let ts = u64::from_le_bytes(data[off + 4..off + 12].try_into().unwrap());
        out.push((ts, &data[off + 12..off + 12 + size]));
        off += 12 + size;
    }
    out
}

fn tile_layout(st: &mut Vp9Stream, frame: &[u8]) -> (usize, Vec<usize>) {
    let mut probs = Probs::defaults();
    let fr = parse_uncompressed_header(st, frame, &mut probs).expect("header parse");
    for i in 0..8 {
        if (fr.refresh_frame_flags >> i) & 1 == 1 {
            st.ref_width[i] = fr.frame_width;
            st.ref_height[i] = fr.frame_height;
        }
    }
    let start = fr.uhdr_bytes + fr.header_size_in_bytes;
    let n = fr.tile_cols() * fr.tile_rows();
    let mut sizes = Vec::new();
    let mut off = start;
    for i in 0..n {
        if i + 1 < n {
            let sz = u32::from_be_bytes([
                frame[off], frame[off + 1], frame[off + 2], frame[off + 3],
            ]) as usize;
            sizes.push(sz);
            off += 4 + sz;
        } else {
            sizes.push(frame.len() - off);
        }
    }
    (start, sizes)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = &args[1];
    let data = std::fs::read(&args[2]).unwrap();
    let hdr_len = u16::from_le_bytes([data[6], data[7]]) as usize;
    let frames = read_ivf_frames(&data);
    if mode == "strip" {
        let mut st = Vp9Stream::new();
        let mut out = Vec::new();
        out.extend_from_slice(&data[..hdr_len]);
        for (i, (ts, frame)) in frames.iter().enumerate() {
            let (start, sizes) = tile_layout(&mut st, frame);
            let mut body = Vec::new();
            body.extend_from_slice(&frame[..start]);
            let mut off = start;
            for (j, &sz) in sizes.iter().enumerate() {
                if j + 1 < sizes.len() {
                    off += 4;
                }
                body.extend_from_slice(&frame[off..off + sz]);
                off += sz;
            }
            println!("frame {i}: tiles {sizes:?} -> stripped {} bytes", body.len());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&ts.to_le_bytes());
            out.extend_from_slice(&body);
        }
        std::fs::write(&args[3], out).unwrap();
    } else if mode == "probe" {
        let mut st = Vp9Stream::new();
        for (i, (_, frame)) in frames.iter().enumerate() {
            let mut probs = Probs::defaults();
            match parse_uncompressed_header(&mut st, frame, &mut probs) {
                Ok(fr) => println!(
                    "frame {i}: type {} show {} er {} profile {} {}x{} refresh {:#04x} ctx_idx {} par {} reset_ctx {} q {} tiles {}x{} hdr_size {} uhdr {} total {}",
                    fr.frame_type, fr.show_frame, fr.error_resilient, fr.profile,
                    fr.frame_width, fr.frame_height, fr.refresh_frame_flags,
                    fr.frame_context_idx, fr.frame_parallel, fr.reset_frame_context,
                    fr.base_q_idx, fr.tile_cols(), fr.tile_rows(),
                    fr.header_size_in_bytes, fr.uhdr_bytes, frame.len()
                ),
                Err(e) => println!("frame {i}: ERR {e}"),
            }
        }
    } else if mode == "repair" {
        match repair_ivf(&data) {
            Ok((repaired, outcomes)) => {
                for (i, o) in outcomes.iter().enumerate() {
                    println!(
                        "frame {i}: type {} tiles {} derived {:?} already_standard {}",
                        o.frame_type, o.tile_count, o.tile_sizes, o.already_standard
                    );
                }
                std::fs::write(&args[3], repaired).unwrap();
                println!("REPAIR OK");
            }
            Err(e) => {
                println!("REPAIR FAILED: {e}");
                std::process::exit(1);
            }
        }
    } else {
        panic!("unknown mode");
    }
}
