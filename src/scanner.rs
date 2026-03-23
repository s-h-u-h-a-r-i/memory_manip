use crate::memory::Process;
use rayon::prelude::*;
use std::cmp::Ordering;
use std::io;

#[derive(Clone, Copy, Debug)]
pub enum ScanType {
    I32,
    F32,
}

impl ScanType {
    pub fn name(self) -> &'static str {
        match self {
            ScanType::I32 => "i32",
            ScanType::F32 => "f32",
        }
    }

    pub fn encode(self, val_str: &str) -> Option<Vec<u8>> {
        match self {
            ScanType::I32 => val_str.parse::<i32>().ok().map(|v| v.to_le_bytes().to_vec()),
            ScanType::F32 => val_str.parse::<f32>().ok().map(|v| v.to_le_bytes().to_vec()),
        }
    }
}

/// One candidate address with the value bytes from the last scan or filter (baseline for relative filters).
#[derive(Clone, Copy, Debug)]
pub struct ScanHit {
    pub addr: u64,
    pub ty: ScanType,
    pub last_bytes: [u8; 4],
}

#[derive(Clone, Copy, Debug)]
pub enum FilterRel {
    Up,
    Down,
    Same,
    Changed,
}

fn read_word(proc: &Process, addr: u64) -> Option<[u8; 4]> {
    let buf = proc.read_bytes(addr, 4).ok()?;
    if buf.len() != 4 {
        return None;
    }
    Some([buf[0], buf[1], buf[2], buf[3]])
}

fn cmp_typed(ty: ScanType, cur: [u8; 4], prev: [u8; 4]) -> Option<Ordering> {
    match ty {
        ScanType::I32 => Some(i32::from_le_bytes(cur).cmp(&i32::from_le_bytes(prev))),
        ScanType::F32 => f32::from_le_bytes(cur).partial_cmp(&f32::from_le_bytes(prev)),
    }
}

// If the value string has a dot, only try f32.
// If it's a whole number, try both — games often store integers as f32.
fn infer_types(val_str: &str) -> &'static [ScanType] {
    if val_str.contains('.') {
        &[ScanType::F32]
    } else {
        &[ScanType::I32, ScanType::F32]
    }
}

pub struct Region {
    pub start: u64,
    pub end: u64,
}

// Upper bound on how much memory we buffer while scanning a region.
// Bigger values are faster but increase peak RAM during `scan`.
const SCAN_CHUNK_SIZE: u64 = 1024 * 1024; // 1 MiB

pub fn readable_regions(pid: u32) -> io::Result<Vec<Region>> {
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", pid))?;
    let mut regions = Vec::new();

    for line in maps.lines() {
        let mut parts = line.splitn(6, ' ');
        let addr_range = parts.next().unwrap_or("");
        let perms = parts.next().unwrap_or("");

        if !perms.starts_with("rw") || perms.contains('s') {
            continue;
        }

        let mut range = addr_range.split('-');
        let start = u64::from_str_radix(range.next().unwrap_or("0"), 16).unwrap_or(0);
        let end = u64::from_str_radix(range.next().unwrap_or("0"), 16).unwrap_or(0);

        if start < end {
            regions.push(Region { start, end });
        }
    }

    Ok(regions)
}

fn scan_hits_in_region(
    proc: &Process,
    region: &Region,
    ty: ScanType,
    target: &[u8],
    last_bytes: [u8; 4],
) -> Vec<ScanHit> {
    let target_len = target.len();
    let overlap = target_len.saturating_sub(1) as u64;

    let mut out = Vec::new();
    let mut pos = region.start;

    while pos < region.end {
        let remaining = region.end - pos;
        let actual_chunk_len = std::cmp::min(remaining, SCAN_CHUNK_SIZE);
        let read_len = std::cmp::min(remaining, actual_chunk_len + overlap);

        let buf = match proc.read_bytes(pos, read_len as usize) {
            Ok(b) => b,
            Err(_) => return Vec::new(), // keep behavior close to "whole-region read failed"
        };

        if buf.len() < target_len {
            break;
        }

        // Starts are valid where the match fully fits in `buf`.
        let buf_possible_starts = buf.len() - target_len + 1;
        // Only count matches whose start lies within the non-overlapped part,
        // so adjacent chunks don't produce duplicates.
        let max_start_exclusive = std::cmp::min(actual_chunk_len as usize, buf_possible_starts);

        for i in 0..max_start_exclusive {
            if buf[i..i + target_len] == *target {
                out.push(ScanHit {
                    addr: pos + i as u64,
                    ty,
                    last_bytes,
                });
            }
        }

        pos += actual_chunk_len;
    }

    out
}

fn scan_hits_for_target(
    proc: &Process,
    ty: ScanType,
    target: &[u8],
    last_bytes: [u8; 4],
) -> Vec<ScanHit> {
    let regions = match readable_regions(proc.pid) {
        Ok(r) => r,
        Err(_) => return vec![],
    };

    regions
        .par_iter()
        .flat_map(|region| scan_hits_in_region(proc, region, ty, target, last_bytes))
        .collect()
}

pub fn scan(proc: &Process, value_str: &str) -> Vec<ScanHit> {
    let mut all: Vec<ScanHit> = Vec::new();
    for &ty in infer_types(value_str) {
        let Some(bytes) = ty.encode(value_str) else {
            continue;
        };
        debug_assert_eq!(bytes.len(), 4);
        let last_bytes: [u8; 4] = bytes[..4].try_into().unwrap();

        let hits = scan_hits_for_target(proc, ty, &bytes, last_bytes);
        println!("  {} matches as {}", hits.len(), ty.name());
        all.extend(hits);
    }
    all
}

pub fn filter_exact(proc: &Process, hits: &[ScanHit], value_str: &str) -> Vec<ScanHit> {
    let mut out = Vec::new();
    for h in hits {
        let Some(bytes) = h.ty.encode(value_str) else {
            continue;
        };
        let Ok(cur) = proc.read_bytes(h.addr, bytes.len()) else {
            continue;
        };
        if cur == bytes.as_slice() {
            let mut last_bytes = [0u8; 4];
            last_bytes.copy_from_slice(&cur[..4]);
            out.push(ScanHit {
                addr: h.addr,
                ty: h.ty,
                last_bytes,
            });
        }
    }
    out
}

pub fn filter_relative(proc: &Process, hits: &[ScanHit], rel: FilterRel) -> Vec<ScanHit> {
    let mut out = Vec::new();
    for h in hits {
        let Some(cur) = read_word(proc, h.addr) else {
            continue;
        };
        let keep = match rel {
            FilterRel::Up => matches!(cmp_typed(h.ty, cur, h.last_bytes), Some(Ordering::Greater)),
            FilterRel::Down => matches!(cmp_typed(h.ty, cur, h.last_bytes), Some(Ordering::Less)),
            FilterRel::Same => cur == h.last_bytes,
            FilterRel::Changed => cur != h.last_bytes,
        };
        if keep {
            out.push(ScanHit {
                addr: h.addr,
                ty: h.ty,
                last_bytes: cur,
            });
        }
    }
    out
}

pub fn display(proc: &Process, addr: u64, ty: ScanType) -> String {
    match proc.read_bytes(addr, 4) {
        Ok(b) if b.len() == 4 => match ty {
            ScanType::I32 => {
                let i = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                format!("0x{:x}  i32={}  bytes={:02x?}", addr, i, b)
            }
            ScanType::F32 => {
                let f = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                format!("0x{:x}  f32={:.4}  bytes={:02x?}", addr, f, b)
            }
        },
        Ok(b) => format!("0x{:x}  bytes={:02x?}", addr, b),
        Err(e) => format!("0x{:x}  <error: {}>", addr, e),
    }
}

pub fn write_value(proc: &Process, addr: u64, val_str: &str, ty: ScanType) -> io::Result<()> {
    let bytes = ty
        .encode(val_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unparseable value"))?;
    println!("Writing {} as {} to 0x{:x}", val_str, ty.name(), addr);
    proc.write_bytes(addr, &bytes)
}
