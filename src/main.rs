use std::io::{self, IsTerminal, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const PORTS: [u16; 5] = [80, 443, 8000, 8080, 8443];
const HELP: &str = "netscanner [IPv4/CIDR | IPv4]\nDefault: 192.168.0.0/16 (192.168.*.*)\nChecks ports 80, 443, 8000, 8080 and 8443. Requires curl.";

fn range(input: &str) -> Result<(u32, usize), String> {
    let (address, bits) = input.split_once('/').unwrap_or((input, "32"));
    let address = address
        .parse::<Ipv4Addr>()
        .map_err(|_| "Invalid IPv4 address")?;
    let bits = bits.parse::<u32>().map_err(|_| "Invalid prefix length")?;
    if !(16..=32).contains(&bits) {
        return Err("Choose a prefix between /16 and /32".into());
    }
    let count = 1usize << (32 - bits);
    Ok((u32::from(address) & !(count as u32 - 1), count))
}

fn web_url(address: SocketAddr) -> Option<String> {
    // Only launch protocol probes after a successful, inexpensive TCP check.
    TcpStream::connect_timeout(&address, Duration::from_millis(250)).ok()?;
    let schemes = if matches!(address.port(), 443 | 8443) {
        ["https", "http"]
    } else {
        ["http", "https"]
    };
    for scheme in schemes {
        let url = format!("{scheme}://{address}/");
        // Local appliances often use self-signed certificates. Accept any real
        // HTTP status, including redirects, login challenges and HEAD refusals.
        let probe = Command::new("curl")
            .args([
                "-q",
                "--noproxy",
                "*",
                "-ksI",
                "--max-time",
                "2",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                &url,
            ])
            .output()
            .ok()?;
        if probe.status.success()
            && matches!(
                probe.stdout.as_slice(),
                [b'1'..=b'5', b'0'..=b'9', b'0'..=b'9']
            )
        {
            return Some(url);
        }
    }
    None
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let target = args.next().unwrap_or_else(|| "192.168.0.0/16".into());
    if matches!(target.as_str(), "-h" | "--help") {
        println!("{HELP}");
        return Ok(());
    }
    if args.next().is_some() {
        return Err(HELP.into());
    }
    let (first, count) = range(&target)?;
    if !Command::new("curl")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return Err("Install curl and ensure it is on PATH".into());
    }
    let total = count * PORTS.len();
    let next = AtomicUsize::new(0);
    let completed = AtomicUsize::new(0);
    let found = AtomicUsize::new(0);
    let terminal = io::stdout().is_terminal();
    let progress = io::stderr().is_terminal();
    let start = Instant::now();
    eprintln!("Scanning {count} addresses on {} ports…", PORTS.len());
    thread::scope(|scope| {
        for _ in 0..256.min(total) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= total {
                    break;
                }
                let ip = Ipv4Addr::from(first + (index / PORTS.len()) as u32);
                let address = SocketAddr::from((ip, PORTS[index % PORTS.len()]));
                if let Some(url) = web_url(address) {
                    found.fetch_add(1, Ordering::Relaxed);
                    if terminal {
                        println!("\r\x1b[K\x1b[36m\u{f0ac}  \x1b]8;;{url}\x1b\\{url}\x1b]8;;\x1b\\\x1b[0m");
                    } else {
                        println!("{url}");
                    }
                }
                completed.fetch_add(1, Ordering::Relaxed);
            });
        }
        while progress && completed.load(Ordering::Relaxed) < total {
            thread::sleep(Duration::from_millis(500));
            eprint!("\r{} / {total} checked", completed.load(Ordering::Relaxed));
            let _ = io::stderr().flush();
        }
    });
    if progress {
        eprint!("\r\x1b[K");
    }
    eprintln!(
        "{} sites found in {:.1}s",
        found.into_inner(),
        start.elapsed().as_secs_f32()
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
