//! AVC420 / AVC444 bitstream framing for the EGFX H.264 path (MS-RDPEGFX
//! 2.2.4.4 / 2.2.4.5) plus H.264 Annex-B NAL-unit splitting.
//!
//! A `RFX_AVC420_BITMAP_STREAM` is a region metablock (the dirty rectangles and
//! their per-region QP/quality) followed by the raw H.264 (Annex-B) bitstream.
//! A `RFX_AVC444_BITMAP_STREAM` prefixes a 32-bit word whose top two bits select
//! which of the two luma/chroma sub-streams are present, then one or two AVC420
//! streams. This module is sans-I/O: it only splits the wire into regions and
//! NAL units; the actual H.264 decode happens on the GPU (Windows).

/// A dirty rectangle (RDPGFX_RECT16): right/bottom exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub left: u16,
    pub top: u16,
    pub right: u16,
    pub bottom: u16,
}

/// Per-region quantization parameter + quality (RDPGFX_AVC420_QUANT_QUALITY).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuantQuality {
    pub qp: u8,
    pub quality: u8,
}

/// A parsed AVC420 stream: its region metadata and the H.264 payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Avc420Stream<'a> {
    pub rects: Vec<Rect>,
    pub quants: Vec<QuantQuality>,
    pub h264: &'a [u8],
}

/// AVC444 luma/chroma stream selector (the top 2 bits of the length word).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Avc444Lc {
    /// Both sub-streams present (stream1 = luma, stream2 = chroma).
    Both,
    /// Luma sub-stream only.
    LumaOnly,
    /// Chroma sub-stream only.
    ChromaOnly,
}

/// A parsed AVC444 stream: the LC selector and one or two AVC420 sub-streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Avc444Stream<'a> {
    pub lc: Avc444Lc,
    pub stream1: Avc420Stream<'a>,
    pub stream2: Option<Avc420Stream<'a>>,
}

#[inline]
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(o)?,
        *b.get(o + 1)?,
        *b.get(o + 2)?,
        *b.get(o + 3)?,
    ]))
}

/// Parse an `RFX_AVC420_BITMAP_STREAM`: the metablock followed by H.264 data.
pub fn parse_avc420(buf: &[u8]) -> Option<Avc420Stream<'_>> {
    let count = u32le(buf, 0)? as usize;
    let meta_bytes = count.checked_mul(10)?.checked_add(4)?;
    if buf.len() < meta_bytes {
        return None;
    }
    let rect_end = 4 + count * 8;
    let mut rects = Vec::with_capacity(count);
    for c in buf[4..rect_end].chunks_exact(8) {
        rects.push(Rect {
            left: u16::from_le_bytes([c[0], c[1]]),
            top: u16::from_le_bytes([c[2], c[3]]),
            right: u16::from_le_bytes([c[4], c[5]]),
            bottom: u16::from_le_bytes([c[6], c[7]]),
        });
    }
    let mut quants = Vec::with_capacity(count);
    for c in buf[rect_end..meta_bytes].chunks_exact(2) {
        quants.push(QuantQuality { qp: c[0], quality: c[1] });
    }
    Some(Avc420Stream {
        rects,
        quants,
        h264: &buf[meta_bytes..],
    })
}

/// Parse an `RFX_AVC444_BITMAP_STREAM`: a 32-bit `(LC, stream1 length)` word,
/// the first AVC420 stream, and — when `LC == 0` — a second one.
///
/// Per MS-RDPEGFX 2.2.4.5, `cbAvc420EncodedBitstream1` (the low 30 bits) is
/// only required when `LC == 0` (`Both`); when `LC == 1` (`LumaOnly`) or
/// `LC == 2` (`ChromaOnly`), Windows 11 / W365 may set it to `0` and place
/// the single bitstream immediately in `buf[4..]`.
pub fn parse_avc444(buf: &[u8]) -> Option<Avc444Stream<'_>> {
    let word = u32le(buf, 0)?;
    let len1 = (word & 0x3FFF_FFFF) as usize;
    let lc = match word >> 30 {
        0 => Avc444Lc::Both,
        1 => Avc444Lc::LumaOnly,
        2 => Avc444Lc::ChromaOnly,
        _ => return None, // value 3 is reserved
    };
    let stream1_bytes = if lc == Avc444Lc::Both {
        buf.get(4..4 + len1)?
    } else if len1 == 0 {
        buf.get(4..)?
    } else {
        buf.get(4..(4 + len1).min(buf.len()))?
    };
    let stream1 = parse_avc420(stream1_bytes)?;
    let stream2 = if lc == Avc444Lc::Both {
        Some(parse_avc420(buf.get(4 + len1..)?)?)
    } else {
        None
    };
    Some(Avc444Stream {
        lc,
        stream1,
        stream2,
    })
}

/// Split an H.264 Annex-B byte stream into its NAL units (without the 3- or
/// 4-byte start codes). Bytes before the first start code are ignored.
/// Uses a single-pass Boyer-Moore-Horspool stride-3 scan (skips ~3x faster
/// across non-zero payload bytes, and eliminates the intermediate `starts` Vec).
pub fn nal_units(h264: &[u8]) -> Vec<&[u8]> {
    let mut nals = Vec::with_capacity(8);
    let len = h264.len();
    let mut i = 0usize;
    let mut cur_payload: Option<usize> = None;
    while i + 2 < len {
        let b2 = h264[i + 2];
        if b2 > 1 {
            // Neither b2 nor anything ending at i+2 can be part of 00 00 01.
            i += 3;
            continue;
        }
        if b2 == 1 {
            if h264[i] == 0 && h264[i + 1] == 0 {
                if let Some(payload) = cur_payload {
                    let end = if i > payload && h264[i - 1] == 0 { i - 1 } else { i };
                    if payload <= end {
                        nals.push(&h264[payload..end]);
                    }
                }
                cur_payload = Some(i + 3);
            }
            i += 3;
            continue;
        }
        // b2 == 0: advance 1 (could be 00 00 01 starting at i+1 or i+2).
        i += 1;
    }
    if let Some(payload) = cur_payload {
        if payload <= len {
            nals.push(&h264[payload..len]);
        }
    }
    nals
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avc420_metablock_then_h264() {
        let mut b = Vec::new();
        b.extend_from_slice(&1u32.to_le_bytes()); // numRegionRects = 1
        b.extend_from_slice(&[0, 0, 0, 0, 0x80, 0x07, 0x38, 0x04]); // 0,0..1920,1080
        b.extend_from_slice(&[51, 100]); // qp/quality
        b.extend_from_slice(&[0x00, 0x00, 0x01, 0x67, 0xAA]); // H.264 (start code + NAL)
        let s = parse_avc420(&b).unwrap();
        assert_eq!(s.rects.len(), 1);
        assert_eq!(s.rects[0].right, 1920);
        assert_eq!(
            s.quants[0],
            QuantQuality {
                qp: 51,
                quality: 100
            }
        );
        assert_eq!(s.h264, &[0x00, 0x00, 0x01, 0x67, 0xAA]);
    }

    #[test]
    fn avc444_luma_only_has_one_substream() {
        // length word: LC=1 (luma only) in top 2 bits, len1 in low 30.
        let stream1 = {
            let mut b = Vec::new();
            b.extend_from_slice(&0u32.to_le_bytes()); // 0 region rects
            b.extend_from_slice(&[0x00, 0x00, 0x01, 0x65]); // H.264
            b
        };
        let mut buf = Vec::new();
        let word = (1u32 << 30) | (stream1.len() as u32);
        buf.extend_from_slice(&word.to_le_bytes());
        buf.extend_from_slice(&stream1);
        let s = parse_avc444(&buf).unwrap();
        assert_eq!(s.lc, Avc444Lc::LumaOnly);
        assert!(s.stream2.is_none());
        assert_eq!(s.stream1.h264, &[0x00, 0x00, 0x01, 0x65]);
    }

    #[test]
    fn avc444_luma_only_with_zero_len1_reads_tail() {
        // Per MS-RDPEGFX 2.2.4.5, LC=1 may leave cbAvc420EncodedBitstream1 == 0
        // and place the single AVC420 bitstream immediately in buf[4..].
        let mut buf = Vec::new();
        let word = 1u32 << 30; // LC=1, len1=0
        buf.extend_from_slice(&word.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // 0 region rects
        buf.extend_from_slice(&[0x00, 0x00, 0x01, 0x67, 0x42]);
        let s = parse_avc444(&buf).unwrap();
        assert_eq!(s.lc, Avc444Lc::LumaOnly);
        assert!(s.stream2.is_none());
        assert_eq!(s.stream1.h264, &[0x00, 0x00, 0x01, 0x67, 0x42]);
    }

    #[test]
    fn avc444_chroma_only_handles_zero_and_explicit_len1() {
        let mut stream1 = Vec::new();
        stream1.extend_from_slice(&0u32.to_le_bytes());
        stream1.extend_from_slice(&[0x00, 0x00, 0x01, 0x61, 0x9A]);

        for len1 in [0u32, stream1.len() as u32] {
            let mut buf = Vec::new();
            let word = (2u32 << 30) | len1; // LC=2 (ChromaOnly)
            buf.extend_from_slice(&word.to_le_bytes());
            buf.extend_from_slice(&stream1);
            let s = parse_avc444(&buf).unwrap();
            assert_eq!(s.lc, Avc444Lc::ChromaOnly);
            assert!(s.stream2.is_none());
            assert_eq!(s.stream1.h264, &[0x00, 0x00, 0x01, 0x61, 0x9A]);
        }
    }

    #[test]
    fn avc444_both_splits_two_substreams() {
        let mk = |nal: u8| {
            let mut b = Vec::new();
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&[0x00, 0x00, 0x01, nal]);
            b
        };
        let s1 = mk(0x67);
        let s2 = mk(0x68);
        let mut buf = Vec::new();
        let word = s1.len() as u32; // LC=0 (top two bits clear) → both substreams
        buf.extend_from_slice(&word.to_le_bytes());
        buf.extend_from_slice(&s1);
        buf.extend_from_slice(&s2);
        let s = parse_avc444(&buf).unwrap();
        assert_eq!(s.lc, Avc444Lc::Both);
        assert_eq!(s.stream1.h264, &[0, 0, 1, 0x67]);
        assert_eq!(s.stream2.unwrap().h264, &[0, 0, 1, 0x68]);
    }

    #[test]
    fn nal_split_three_and_four_byte_start_codes() {
        // 4-byte start, NAL [0x67,0x42], then 3-byte start, NAL [0x68,0xCE].
        let stream = [
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, // 4-byte start + NAL
            0x00, 0x00, 0x01, 0x68, 0xCE, // 3-byte start + NAL
        ];
        let nals = nal_units(&stream);
        assert_eq!(nals.len(), 2);
        assert_eq!(nals[0], &[0x67, 0x42]);
        assert_eq!(nals[1], &[0x68, 0xCE]);
    }

    #[test]
    fn nal_split_single_unit() {
        let stream = [0x00, 0x00, 0x01, 0x09, 0x10];
        assert_eq!(nal_units(&stream), vec![&[0x09, 0x10][..]]);
    }
}
