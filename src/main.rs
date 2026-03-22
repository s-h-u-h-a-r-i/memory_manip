mod memory;
mod scanner;

use clap::Parser;
use sysinfo::System;

#[derive(Parser)]
#[command(name = "memory_manip")]
struct Cli {
    #[arg(long, short)]
    games: bool,
}

fn is_main_thread(pid: u32) -> bool {
    let path = format!("/proc/{}/status", pid);
    let Ok(content) = std::fs::read_to_string(&path) else {
        return false;
    };
    for line in content.lines() {
        if let Some(val) = line.strip_prefix("Tgid:\t") {
            return val.trim().parse::<u32>().ok() == Some(pid);
        }
    }
    false
}

fn is_steam_process(pid: u32) -> bool {
    let path = format!("/proc/{}/environ", pid);
    let Ok(content) = std::fs::read_to_string(&path) else {
        return false;
    };
    content
        .split('\0')
        .any(|var| var.starts_with("SteamGameId="))
}

fn list_processes(games_only: bool) -> Vec<(u32, String)> {
    let mut sys = System::new_all();
    sys.refresh_all();

    let mut processes = sys
        .processes()
        .iter()
        .filter_map(|(pid, process)| {
            let pid_u32 = pid.as_u32();
            if !is_main_thread(pid_u32) {
                return None;
            }
            if games_only && !is_steam_process(pid_u32) {
                return None;
            }
            let name = process.name().to_string_lossy().to_string();
            Some((pid_u32, name))
        })
        .collect::<Vec<(u32, String)>>();

    processes.sort_by_key(|(_, name)| name.clone());
    processes
}

fn run_session(proc: &memory::Process) {
    let mut results: Vec<(u64, scanner::ScanValue)> = Vec::new();

    loop {
        print!("> ");
        std::io::Write::flush(&mut std::io::stdout()).unwrap();

        let mut input = String::new();
        std::io::stdin().read_line(&mut input).unwrap();
        let input = input.trim();

        let start = std::time::Instant::now();
        let parts: Vec<&str> = input.splitn(3, ' ').collect();
        match parts.as_slice() {
            // scan <val>         — searches both i32 and f32
            // scan i32 <val>     — searches only i32
            // scan f32 <val>     — searches only f32
            ["scan", a, b] if *a == "i32" || *a == "f32" => {
                results = scanner::scan(proc, b, Some(a));
                println!("Found {} addresses", results.len());
            }
            ["scan", val] => {
                results = scanner::scan(proc, val, None);
                println!("Found {} addresses ({} i32, {} f32)",
                    results.len(),
                    results.iter().filter(|(_, sv)| matches!(sv, scanner::ScanValue::I32)).count(),
                    results.iter().filter(|(_, sv)| matches!(sv, scanner::ScanValue::F32)).count(),
                );
            }
            ["filter", val] => {
                if results.is_empty() {
                    println!("No active scan. Run scan first.");
                } else {
                    results.retain(|(addr, sv)| sv.matches_filter(proc, *addr, val));
                    println!("{} addresses remaining ({} i32, {} f32)",
                        results.len(),
                        results.iter().filter(|(_, sv)| matches!(sv, scanner::ScanValue::I32)).count(),
                        results.iter().filter(|(_, sv)| matches!(sv, scanner::ScanValue::F32)).count(),
                    );
                }
            }
            ["list"] => {
                if results.is_empty() {
                    println!("No results.");
                } else {
                    for (addr, sv) in &results {
                        println!("{}", sv.display(proc, *addr));
                    }
                }
            }
            ["write", "all", val] => {
                if results.is_empty() {
                    println!("No active scan results to write to.");
                } else {
                    let mut ok = 0;
                    for (addr, sv) in &results {
                        match sv.write_value(proc, *addr, val) {
                            Ok(_) => ok += 1,
                            Err(e) => println!("0x{:x} failed: {}", addr, e),
                        }
                    }
                    println!("Written to {}/{} addresses", ok, results.len());
                }
            }
            ["write", addr, val] => {
                match u64::from_str_radix(addr.trim_start_matches("0x"), 16) {
                    Ok(addr) => {
                        // infer type: if val contains '.', write as f32, else i32
                        let result = if val.contains('.') {
                            val.parse::<f32>().map_err(|e| e.to_string())
                                .and_then(|v| proc.write::<f32>(addr, v).map_err(|e| e.to_string()))
                        } else {
                            val.parse::<i32>().map_err(|e| e.to_string())
                                .and_then(|v| proc.write::<i32>(addr, v).map_err(|e| e.to_string()))
                        };
                        match result {
                            Ok(_) => println!("Written"),
                            Err(e) => println!("Error: {}", e),
                        }
                    }
                    Err(_) => println!("Invalid address"),
                }
            }
            ["quit"] | ["exit"] => break,
            _ => println!(
                "Commands:\n  scan [i32|f32] <val>   (omit type to search both)\n  filter <val>\n  list\n  write all <val>\n  write <addr> <val>\n  quit"
            ),
        }
        println!("Command took {:?}", start.elapsed());
    }
}

fn main() {
    let cli = Cli::parse();

    let processes = list_processes(cli.games);

    if processes.is_empty() {
        println!("No processes found.");
        std::process::exit(1);
    }

    for (i, (pid, name)) in processes.iter().enumerate() {
        println!("[{}] {} (PID: {})", i, name, pid);
    }

    println!("\nSelect a process by number:");
    let mut input = String::new();
    std::io::stdin().read_line(&mut input).unwrap();

    let index: usize = match input.trim().parse() {
        Ok(n) => n,
        Err(_) => {
            println!("Invalid input.");
            std::process::exit(1);
        }
    };

    let Some((pid, name)) = processes.get(index) else {
        println!("Index out of range.");
        std::process::exit(1)
    };

    match memory::Process::attach(*pid) {
        Ok(proc) => {
            println!("Attached to: {} as (PID: {})", name, proc.pid);
            run_session(&proc);
        }
        Err(e) => {
            println!("Failed to attach: {}", e);
            std::process::exit(1)
        }
    }
}
