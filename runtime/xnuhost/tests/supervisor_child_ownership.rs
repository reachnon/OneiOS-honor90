// SPDX-License-Identifier: MIT
//! Exercise the real iKernel signalfd/reap loop in its own process. Linux coalesces SIGCHLD;
//! make both owners' children waitable before the supervisor drains one batch, without a sleep.
use std::io::{self, BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use xnuhost::ikernel_host::supervisor::{self, End};

fn command(mode: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.env("ONEIOS_TEST_SUPERVISOR_ROLE", mode);
    cmd
}

fn worker_command(mode: &str) -> Command {
    let mut cmd = supervisor::worker_command(std::env::current_exe().unwrap());
    cmd.env("ONEIOS_TEST_SUPERVISOR_ROLE", mode);
    cmd
}

fn assert_reaped(pid: u32) {
    // SAFETY: only known PIDs from our isolated fixture; zero would mean live, positive unreaped.
    assert_eq!(unsafe { libc::waitpid(pid as i32, std::ptr::null_mut(), libc::WNOHANG) }, -1);
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ECHILD));
}

/// Observe a waitable exit without consuming the status being tested.
fn waitable(pid: u32) {
    loop {
        // SAFETY: waitid fills this siginfo; WNOWAIT leaves the child for its owner.
        let rc = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOWAIT)
        };
        if rc == 0 {
            return;
        }
        let err = io::Error::last_os_error();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted, "waiting for child: {err}");
    }
}

// The test supervises children with waitpid rather than std::process::Child::wait. The short-lived
// launchd stand-in deliberately leaves an unreaped child for the subreaper; never a shared test harness.
#[allow(clippy::zombie_processes)]
fn main() {
    match std::env::var("ONEIOS_TEST_SUPERVISOR_ROLE").ok().as_deref() {
        Some("launchd") => {
            let orphan = command("orphan").stdout(Stdio::null()).spawn().unwrap();
            println!("{}", orphan.id());
            std::process::exit(17);
        }
        Some("orphan") => {
            // This guest descendant leaves the original process group, like a daemon.
            // SAFETY: setsid changes only this disposable process.
            assert_ne!(unsafe { libc::setsid() }, -1);
            std::process::exit(31);
        }
        Some("alive") => {
            std::thread::sleep(std::time::Duration::from_secs(5));
            return;
        }
        Some(code) => {
            // Synthetic helper output and status only, no route operation or hardware access.
            println!("result {code}");
            std::process::exit(code.parse().unwrap());
        }
        None => {}
    }

    supervisor::become_subreaper().unwrap();
    let signals = supervisor::signal_fd().unwrap();
    std::thread::scope(|s| {
        let (ready, started) = mpsc::sync_channel(0);
        let (resume, suspended) = mpsc::sync_channel(0);
        let worker = s.spawn(move || {
            let helpers = [0, 23].map(|code| {
                let child = worker_command(&code.to_string()).stdout(Stdio::piped()).spawn().unwrap();
                waitable(child.id());
                child
            });
            // Fire-and-forget audio-style helper: same worker as the route commands, default process group.
            let audio = command("0").stdout(Stdio::null()).spawn().unwrap();
            waitable(audio.id());
            ready.send(audio.id()).unwrap();
            suspended.recv().unwrap();
            helpers.map(|child| child.wait_with_output())
        });
        let audio = started.recv().unwrap();
        let mut launchd = command("launchd").stdout(Stdio::piped()).spawn().unwrap();
        let mut line = String::new();
        BufReader::new(launchd.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let orphan = line.trim().parse().unwrap();
        waitable(launchd.id());
        waitable(orphan); // adoption and exit both happened
        let gpu = command("5").stdout(Stdio::null()).spawn().unwrap();
        waitable(gpu.id());

        let end = supervisor::wait(&signals, launchd.id() as i32, Some(gpu.id() as i32), 1000, &|| {}).unwrap();
        resume.send(()).unwrap();
        let outputs = worker.join().unwrap();
        assert_eq!(end, End::Exited(17 << 8), "launchd wins the coalesced GPU/launchd exit");
        for (code, result) in [0, 23].into_iter().zip(outputs) {
            let output = result.expect("the route worker, not the supervisor, owns its helper's status");
            assert_eq!(output.status.code(), Some(code));
            assert_eq!(output.stdout, format!("result {code}\n").as_bytes());
        }
        for pid in [orphan, gpu.id(), launchd.id(), audio] {
            assert_reaped(pid);
        }
    });

    // On forced return descendants are killed by PID, not by process group. An active worker is included.
    std::thread::scope(|s| {
        let (ready, started) = mpsc::sync_channel(0);
        let (resume, suspended) = mpsc::sync_channel(0);
        s.spawn(move || {
            let child = worker_command("alive").spawn().unwrap();
            ready.send(child.id()).unwrap();
            suspended.recv().unwrap();
        });
        let pid = started.recv().unwrap();
        // SAFETY: the child is alive and held by this stand-in worker.
        assert_eq!(unsafe { libc::getpgid(pid as i32) }, pid as i32);
        assert!(supervisor::kill_all() > 0);
        assert_reaped(pid);
        resume.send(()).unwrap();
    });
}
