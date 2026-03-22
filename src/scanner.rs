use crate::memory::Process;
use rayon::prelude::*;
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

fn scan_bytes(proc: &Process, target: &[u8]) -> Vec<u64> {
    let size = target.len();
    let regions = match readable_regions(proc.pid) {
        Ok(r) => r,
        Err(_) => return vec![],
    };

    regions
        .par_iter()
        .flat_map(|region| {
            let mut matches = Vec::new();
            let len = (region.end - region.start) as usize;
            let Ok(buf) = proc.read_bytes(region.start, len) else {
                return matches;
            };
            for i in 0..buf.len().saturating_sub(size - 1) {
                if buf[i..i + size] == *target {
                    matches.push(region.start + i as u64);
                }
            }
            matches
        })
        .collect()
}

pub fn scan(proc: &Process, value_str: &str) -> Vec<(u64, ScanType)> {
    let mut all: Vec<(u64, ScanType)> = Vec::new();
    for &ty in infer_types(value_str) {
        let Some(bytes) = ty.encode(value_str) else {
            continue;
        };
        let addrs = scan_bytes(proc, &bytes);
        println!("  {} matches as {}", addrs.len(), ty.name());
        for addr in addrs {
            all.push((addr, ty));
        }
    }
    all
}

pub fn filter_addrs(
    proc: &Process,
    addrs: &[(u64, ScanType)],
    value_str: &str,
) -> Vec<(u64, ScanType)> {
    addrs
        .iter()
        .copied()
        .filter(|&(addr, ty)| {
            let Some(bytes) = ty.encode(value_str) else {
                return false;
            };
            proc.read_bytes(addr, bytes.len())
                .map(|cur| cur == bytes)
                .unwrap_or(false)
        })
        .collect()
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
