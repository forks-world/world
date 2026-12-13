//! Inspect macOS executables with World's native Silo Mach-O preflight check.

#[cfg(target_os = "macos")]
fn main() {
    let mut exit_code = 0;
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: macos_preflight_check <executable> [...]");
        std::process::exit(2);
    }
    for arg in args {
        let path = std::path::Path::new(&arg);
        match world_runtime::silo::check_executable_injectable(path) {
            Ok(()) => {
                println!(
                    "{}",
                    serde_json::json!({
                        "path": arg,
                        "injectable": true,
                    })
                );
            }
            Err(err) => {
                exit_code = 1;
                println!(
                    "{}",
                    serde_json::json!({
                        "path": arg,
                        "injectable": false,
                        "error": format!("{err:#}"),
                    })
                );
            }
        }
    }
    std::process::exit(exit_code);
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("macos_preflight_check is macOS-only");
    std::process::exit(2);
}
