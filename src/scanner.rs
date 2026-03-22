use crate::memory::Process;
use rayon::prelude::*;
use std::io;

pub struct Region {
    pub start: u64,
    pub end: u64,
}

#[derive(Clone, Copy, Debug)]
pub enum ScanValue {
    I32,
    F32,
}

impl ScanValue {
    pub fn matches_filter(&self, proc: &Process, addr: u64, filter_str: &str) -> bool {
        match self {
            ScanValue::I32 => {
                filter_str.parse::<i32>().ok().and_then(|v| proc.read::<i32>(addr).ok().map(|cur| cur == v)).unwrap_or(false)
            }
            ScanValue::F32 => {
                filter_str.parse::<f32>().ok().and_then(|v| proc.read::<f32>(addr).ok().map(|cur| cur == v)).unwrap_or(false)
            }
        }
    }

    pub fn display(&self, proc: &Process, addr: u64) -> String {
        match self {
            ScanValue::I32 => match proc.read::<i32>(addr) {
                Ok(v) => format!("0x{:x} [i32] = {}", addr, v),
                Err(e) => format!("0x{:x} [i32] = <error: {}>", addr, e),
            },
            ScanValue::F32 => match proc.read::<f32>(addr) {
                Ok(v) => format!("0x{:x} [f32] = {}", addr, v),
                Err(e) => format!("0x{:x} [f32] = <error: {}>", addr, e),
            },
        }
    }

    pub fn write_value(&self, proc: &Process, addr: u64, val_str: &str) -> io::Result<()> {
        match self {
            ScanValue::I32 => {
                let v = val_str.parse::<i32>().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                proc.write::<i32>(addr, v)
            }
            ScanValue::F32 => {
                let v = val_str.parse::<f32>().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                proc.write::<f32>(addr, v)
            }
        }
    }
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

fn scan_raw<T: Copy + PartialEq + Sync>(proc: &Process, target: T) -> Vec<u64> {
    let size = std::mem::size_of::<T>();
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
                let val = unsafe { std::ptr::read_unaligned(buf[i..].as_ptr() as *const T) };
                if val == target {
                    matches.push(region.start + i as u64);
                }
            }
            matches
        })
        .collect()
}

pub fn scan(proc: &Process, value_str: &str, type_hint: Option<&str>) -> Vec<(u64, ScanValue)> {
    let mut results = Vec::new();

    let do_i32 = matches!(type_hint, None | Some("i32"));
    let do_f32 = matches!(type_hint, None | Some("f32"));

    if do_i32 {
        if let Ok(v) = value_str.parse::<i32>() {
            results.extend(scan_raw::<i32>(proc, v).into_iter().map(|a| (a, ScanValue::I32)));
        }
    }

    if do_f32 {
        if let Ok(v) = value_str.parse::<f32>() {
            results.extend(scan_raw::<f32>(proc, v).into_iter().map(|a| (a, ScanValue::F32)));
        }
    }

    results
}
