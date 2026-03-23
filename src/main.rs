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

fn split_first(input: &str) -> (&str, &str) {
    match input.split_once(char::is_whitespace) {
        Some((a, b)) => (a, b.trim_start()),
        None => (input, ""),
    }
}

fn run_session(proc: &memory::Process) {
    let mut results: Vec<scanner::ScanHit> = Vec::new();

    loop {
        print!("> ");
        std::io::Write::flush(&mut std::io::stdout()).unwrap();

        let mut input = String::new();
        std::io::stdin().read_line(&mut input).unwrap();
        let input = input.trim();

        let start = std::time::Instant::now();
        let (cmd, rest) = split_first(input);
        match cmd {
            "scan" => {
                if rest.is_empty() {
                    println!("Usage: scan <val>");
                } else {
                    results = scanner::scan(proc, rest);
                    println!("Found {} addresses total", results.len());
                }
            }
            "filter" => {
                if results.is_empty() {
                    println!("No active scan. Run scan first.");
                } else if rest.is_empty() {
                    println!(
                        "Usage: filter <val>\n       filter up | down | same | changed\n       (aliases: increased, decreased, unchanged)"
                    );
                } else {
                    let kw = rest.to_lowercase();
                    results = match kw.as_str() {
                        "up" | "increased" => {
                            scanner::filter_relative(proc, &results, scanner::FilterRel::Up)
                        }
                        "down" | "decreased" => {
                            scanner::filter_relative(proc, &results, scanner::FilterRel::Down)
                        }
                        "same" | "unchanged" => {
                            scanner::filter_relative(proc, &results, scanner::FilterRel::Same)
                        }
                        "changed" => {
                            scanner::filter_relative(proc, &results, scanner::FilterRel::Changed)
                        }
                        _ => scanner::filter_exact(proc, &results, rest),
                    };
                    println!("{} addresses remaining", results.len());
                }
            }
            "list" => {
                if results.is_empty() {
                    println!("No results.");
                } else {
                    for h in &results {
                        println!("{}", scanner::display(proc, h.addr, h.ty));
                    }
                }
            }
            "write" => {
                if rest.starts_with("all ") {
                    let val = rest["all ".len()..].trim();
                    if results.is_empty() {
                        println!("No active scan results to write to.");
                    } else if val.is_empty() {
                        println!("Usage: write all <val>");
                    } else {
                        let mut ok = 0;
                        for h in &results {
                            match scanner::write_value(proc, h.addr, val, h.ty) {
                                Ok(_) => ok += 1,
                                Err(e) => println!("0x{:x} failed: {}", h.addr, e),
                            }
                        }
                        println!("Written to {}/{} addresses", ok, results.len());
                    }
                } else {
                    let mut it = rest.splitn(2, char::is_whitespace);
                    let addr_str = it.next().unwrap_or("").trim();
                    let val = it.next().unwrap_or("").trim();
                    if addr_str.is_empty() || val.is_empty() {
                        println!("Usage: write <addr> <val>  or  write all <val>");
                    } else {
                        match u64::from_str_radix(addr_str.trim_start_matches("0x"), 16) {
                            Ok(addr) => {
                                match results.iter().find(|h| h.addr == addr).map(|h| h.ty) {
                                    Some(ty) => match scanner::write_value(proc, addr, val, ty) {
                                        Ok(_) => println!("Written"),
                                        Err(e) => println!("Error: {}", e),
                                    },
                                    None => println!("Address not in scan results. Run scan/filter first."),
                                }
                            }
                            Err(_) => println!("Invalid address"),
                        }
                    }
                }
            }
            "quit" | "exit" => break,
            _ => println!(
                "Commands:\n  scan <val>\n  filter <val> | up | down | same | changed\n  list\n  write all <val>\n  write <addr> <val>\n  quit"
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
