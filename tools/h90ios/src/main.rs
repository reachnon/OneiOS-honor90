// SPDX-License-Identifier: MIT
//! Unified debug CLI for the HONOR 90 (REA-NX9 / HNREA) iOS port.
//!
//! Wraps `oneios-tool` (akshaynexus/OneiOS, hosted adb debug channel) and
//! `op10tool` (akshaynexus/iOSPlus10, native USB UDP 5140/5141 debug channel)
//! behind a single entry point without reimplementing either tool.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum BootMode {
    /// Hosted XNU / iKernel over Android via adb (OneiOS — default for Honor 90).
    Hosted,
    /// Native bare-metal XNU over USB Ethernet gadget (iOSPlus10 / op10tool).
    Native,
}

#[derive(Parser)]
#[command(
    name = "h90ios",
    version,
    about = "Unified debug CLI for HONOR 90 (REA-NX9 / HNREA) wrapping oneios-tool and op10tool"
)]
struct Cli {
    /// Boot/debug transport mode.
    #[arg(long, value_enum, default_value_t = BootMode::Hosted, global = true)]
    mode: BootMode,

    /// Path to oneios-tool binary (overrides ONEIOS_TOOL and repo/PATH lookup).
    #[arg(long, global = true)]
    oneios_tool: Option<PathBuf>,

    /// Path to op10tool binary (overrides OP10TOOL and PATH lookup).
    #[arg(long, global = true)]
    op10tool: Option<PathBuf>,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Capture and decode boot logs (adb session logs on hosted; op10tool bootlog on native).
    BootLog {
        /// Extra arguments forwarded to `oneios-tool phone log` / `op10tool bootlog`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Fetch and symbolize the last kernel/session panic via oneios-tool (and op10tool on native).
    Panic {
        /// Optional log file or kernel binary/arguments forwarded to `oneios-tool sym kernel`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Stream or inspect the live console (adb xnuhost.log/dmesg on hosted; USB ctl log on native).
    Log {
        /// Follow live log output.
        #[arg(short, long)]
        follow: bool,
        /// Read decoded iOS unified log (`oneios-tool ioslog`) instead of `xnuhost.log`.
        #[arg(long)]
        ios: bool,
        /// Extra arguments forwarded to the underlying tool.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Send a command to the native USB command server (`op10tool ctl`, UDP 5141).
    Ctl {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Stage, configure, and inspect the phone over adb (`oneios-tool phone`).
    Phone {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run read-only Honor 90 hardware checks over adb (verify-host + bridgectl treble).
    Probe {
        /// Remote stage directory on the phone.
        #[arg(long, default_value = "/data/local/tmp/oneios")]
        stage: String,
    },
}

fn find_oneios_tool(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(v) = env::var("ONEIOS_TOOL") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    let repo_bin = PathBuf::from("tools/oneios-tool/target/release/oneios-tool");
    if repo_bin.is_file() {
        return repo_bin;
    }
    PathBuf::from("oneios-tool")
}

fn find_op10tool(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(v) = env::var("OP10TOOL") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    PathBuf::from("op10tool")
}

fn exec_passthrough(program: &Path, args: &[String]) -> Result<i32> {
    let status = Command::new(program)
        .args(args)
        .status()
        .with_context(|| format!("failed to execute `{}` (is it built/installed on PATH?)", program.display()))?;
    Ok(status.code().unwrap_or(1))
}

fn run(cli: Cli) -> Result<i32> {
    let oneios = find_oneios_tool(cli.oneios_tool.as_deref());
    let op10 = find_op10tool(cli.op10tool.as_deref());

    match cli.command {
        Cmd::BootLog { args } => match cli.mode {
            BootMode::Hosted => {
                let mut cmd = vec!["phone".to_string(), "pull-log".to_string()];
                cmd.extend(args);
                exec_passthrough(&oneios, &cmd)
            }
            BootMode::Native => {
                let mut cmd = vec!["bootlog".to_string()];
                cmd.extend(args);
                exec_passthrough(&op10, &cmd)
            }
        },
        Cmd::Panic { args } => {
            if args.is_empty() {
                match cli.mode {
                    BootMode::Hosted => {
                        let cmd = vec!["log".to_string(), "--help".to_string()];
                        eprintln!("hint: pass panic log / kernel args to forward to `oneios-tool sym kernel`, or inspect latest session with `h90ios boot-log`");
                        exec_passthrough(&oneios, &cmd)
                    }
                    BootMode::Native => exec_passthrough(&op10, &["bootlog".to_string()]),
                }
            } else {
                let mut cmd = vec!["sym".to_string(), "kernel".to_string()];
                cmd.extend(args);
                exec_passthrough(&oneios, &cmd)
            }
        }
        Cmd::Log { follow, ios, args } => match cli.mode {
            BootMode::Hosted => {
                let mut cmd =
                    if ios { vec!["ioslog".to_string()] } else { vec!["phone".to_string(), "log".to_string()] };
                if follow && !ios {
                    cmd.push("--follow".to_string());
                }
                cmd.extend(args);
                exec_passthrough(&oneios, &cmd)
            }
            BootMode::Native => {
                let mut cmd = vec!["ctl".to_string(), "log".to_string()];
                cmd.extend(args);
                exec_passthrough(&op10, &cmd)
            }
        },
        Cmd::Ctl { args } => {
            let mut cmd = vec!["ctl".to_string()];
            cmd.extend(args);
            exec_passthrough(&op10, &cmd)
        }
        Cmd::Phone { args } => {
            let mut cmd = vec!["phone".to_string()];
            cmd.extend(args);
            exec_passthrough(&oneios, &cmd)
        }
        Cmd::Probe { stage } => {
            let script = format!(
                "sh -c 'if [ -x {s}/bin/bridgectl ]; then su -c \"{s}/bin/bridgectl host; {s}/bin/bridgectl treble\"; else getprop ro.product.model; getprop ro.product.device; getprop ro.soc.model; fi'",
                s = stage
            );
            let status =
                Command::new("adb").args(["shell", &script]).status().context("failed to execute `adb shell`")?;
            if !status.success() {
                bail!("adb probe exited with status {:?}", status.code());
            }
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from((code & 0xff) as u8),
        Err(err) => {
            eprintln!("h90ios: {err:#}");
            ExitCode::from(1)
        }
    }
}
