# Memory Manip

A Rust command-line prototype for inspecting numeric values in a running Linux process. I started it to understand how the search-and-refine workflow in game memory editors works. The project focuses on process I/O, typed comparisons, and scanning a large address space without loading it all into memory at once.

## What it does

- Searches readable memory regions for 32-bit integers and floating-point values.
- Keeps a set of candidate matches so a later scan can narrow it by an exact value or by whether the value changed.
- Supports updating a selected numeric value during an interactive session.

Use the tool with a process you own or are authorised to inspect.

## How it is organised

| File | Responsibility |
| --- | --- |
| [`src/main.rs`](src/main.rs) | Command-line arguments, process selection, and the interactive session. |
| [`src/memory.rs`](src/memory.rs) | Linux process memory I/O. |
| [`src/scanner.rs`](src/scanner.rs) | Region discovery, typed comparisons, scanning, and filtering. |

The scanner reads regions in chunks and uses Rayon to scan regions in parallel. It accounts for values that straddle chunk boundaries. Each match retains its numeric type and the bytes last observed so subsequent filters can compare against the previous scan.

## Build

Use Linux and a current Rust toolchain with Cargo. From the repository root:

```sh
cargo build --locked
cargo run --locked -- --help
```

Linux access controls determine which processes are available to inspect. The interactive scanner is an experimental implementation.
