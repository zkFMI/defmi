use std::{env, fs, process::ExitCode};

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() != 2 {
        return Err("usage: zkfmi-dsl check|compile|graph DEFINITION.json (output: stdout)".into());
    }
    let source = fs::read(&args[1]).map_err(|e| e.to_string())?;
    let program = zkfmi_dsl::compile(&source)?;
    match args[0].as_str() {
        "check" => println!(
            "{}",
            serde_json::json!({"application": program.application, "digest": program.digest()?, "visibility": program.visibility})
        ),
        "compile" => println!(
            "{}",
            serde_json::to_string_pretty(&program).map_err(|e| e.to_string())?
        ),
        "graph" => print!("{}", program.mermaid()?),
        _ => return Err("unknown command".into()),
    }
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("zkfmi-dsl: {e}");
            ExitCode::FAILURE
        }
    }
}
