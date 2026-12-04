//! Start a service binary and read what it logs while loading its config.
//!
//! The loader warns about what it falls back on, and a warning emitted before the binary
//! starts logging is lost (see [`crate::log_filter`]). Unit tests of the loader cannot see
//! that: only the binary's own `main` decides the order. So each service has an
//! integration test that runs its binary through [`config_load_output`] and requires the
//! warning in what the process printed.

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// A path no machine has: the loader warns that it cannot read the key file.
pub const MISSING_PASETO_PUBLIC_KEY: &str = "/nonexistent/construct-boot-check/paseto_public.pem";

/// The warning the loader prints for [`MISSING_PASETO_PUBLIC_KEY`].
pub const PASETO_FILE_WARNING: &str = "Failed to read PASETO_PUBLIC_KEY from file";

/// Run `binary` in development mode with a cleared environment, in an empty directory
/// (so no operator `.env` is read), `PASETO_PUBLIC_KEY` naming a missing file, and the
/// database and Redis on a closed local port. Returns everything it printed on stdout
/// and stderr until every one of `needles` has appeared, the process exited, or
/// `deadline` passed; the process is killed then.
pub fn config_load_output(
    binary: &str,
    extra_env: &[(&str, &str)],
    needles: &[&str],
    deadline: Duration,
) -> String {
    static RUNS: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "construct-boot-check-{}-{}",
        std::process::id(),
        RUNS.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create the boot-check directory");
    // dotenv searches parent directories; an empty file here stops it.
    std::fs::write(dir.join(".env"), "").expect("write an empty .env");

    let mut child = Command::new(binary)
        .env_clear()
        .env("ENVIRONMENT", "development")
        .env("INSTANCE_DOMAIN", "boot-check.invalid")
        .env("PASETO_PUBLIC_KEY", MISSING_PASETO_PUBLIC_KEY)
        // Port 9 (discard) is closed on a test machine: connecting fails at once.
        .env(
            "DATABASE_URL",
            "postgres://boot-check@127.0.0.1:9/boot_check",
        )
        .env("REDIS_URL", "redis://127.0.0.1:9")
        .env("LOG_HASH_SALT", "boot-check-log-salt-not-a-real-one")
        .envs(extra_env.iter().copied())
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("start {binary}: {e}"));

    let (tx, rx) = mpsc::channel::<String>();
    let readers: Vec<_> = [
        Box::new(child.stdout.take().expect("piped stdout")) as Box<dyn Read + Send>,
        Box::new(child.stderr.take().expect("piped stderr")),
    ]
    .into_iter()
    .map(|stream| {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        })
    })
    .collect();
    drop(tx);

    let end = Instant::now() + deadline;
    let mut output = String::new();
    while !needles.iter().all(|n| output.contains(n)) {
        let left = end.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) => {
                output.push_str(&line);
                output.push('\n');
            }
            // Both streams closed (the process exited) or the deadline passed.
            Err(_) => break,
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    for reader in readers {
        let _ = reader.join();
    }
    while let Ok(line) = rx.try_recv() {
        output.push_str(&line);
        output.push('\n');
    }
    let _ = std::fs::remove_dir_all(&dir);
    output
}
