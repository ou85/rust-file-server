use crate::{key_store, tools::password::prompt_offline};
use rust_file_server::rfs2_keys::{Profile, random};
use rust_file_server::secure_memory::{self, SecretPage};
use std::{error::Error, path::PathBuf, process::Command, time::Instant};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const HELP: &str = "RFS-035 test fixtures only
  key-fixture-init --data-dir PATH [--profile standard|strong|hardened] [--file-login]
  verify-master-password --data-dir PATH
  change-master-password --data-dir PATH [--profile standard|strong|hardened]
  rotate-rfs-key --data-dir PATH --backup-dir EXISTING_PRIVATE_DIRECTORY [--resume]
  argon2-bench [--repeats N]";

pub fn handles(command: &str) -> bool {
    matches!(
        command,
        "key-fixture-init"
            | "verify-master-password"
            | "change-master-password"
            | "rotate-rfs-key"
            | "argon2-bench"
            | "__argon2-sample"
    )
}

fn profile(name: &str) -> Result<Profile> {
    match name {
        "standard" => Ok(Profile::STANDARD),
        "strong" => Ok(Profile::STRONG),
        "hardened" => Ok(Profile::HARDENED),
        _ => Err("Choose standard, strong or hardened".into()),
    }
}

async fn read_master(message: &str) -> Result<(SecretPage, usize)> {
    let mut password = SecretPage::new(1026)?;
    let len = prompt_offline(&mut password, message, 1024).await?;
    Ok((password, len))
}

async fn new_password() -> Result<(SecretPage, usize)> {
    let (password, len) = read_master("New master password: ").await?;
    let (confirmation, confirmed) = read_master("Repeat new master password: ").await?;
    if password[..len] != confirmation[..confirmed] {
        return Err("Passwords do not match".into());
    }
    if len < 16 {
        return Err("Master password must contain at least 16 UTF-8 bytes".into());
    }
    Ok((password, len))
}

pub async fn run(command: &str, args: &[String]) -> Result<()> {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{HELP}");
        return Ok(());
    }
    if command == "argon2-bench" {
        let repeats = match args {
            [] => 5,
            [flag, value] if flag == "--repeats" => value.parse()?,
            _ => return Err(HELP.into()),
        };
        if !(3..=30).contains(&repeats) {
            return Err("Use 3–30 repeats".into());
        }
        return benchmark(repeats);
    }
    if command == "__argon2-sample" {
        let [value] = args else {
            return Err("Expected a profile".into());
        };
        return sample(profile(value)?);
    }

    let (mut data, mut backup, mut selected) = (None, None, None);
    let mut resume = false;
    let mut file_login = false;
    let mut iter = args.iter();
    while let Some(option) = iter.next() {
        match option.as_str() {
            "--data-dir" if data.is_none() => data = Some(PathBuf::from(iter.next().ok_or(HELP)?)),
            "--backup-dir" if command == "rotate-rfs-key" && backup.is_none() => {
                backup = Some(PathBuf::from(iter.next().ok_or(HELP)?));
            }
            "--file-login" if command == "key-fixture-init" && !file_login => file_login = true,
            "--resume" if command == "rotate-rfs-key" && !resume => resume = true,
            "--profile"
                if matches!(command, "key-fixture-init" | "change-master-password")
                    && selected.is_none() =>
            {
                selected = Some(profile(iter.next().ok_or(HELP)?)?);
            }
            _ => return Err(HELP.into()),
        }
    }
    let data = data.ok_or(HELP)?;
    secure_memory::configure(true)?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let operation = async {
        if command == "key-fixture-init" {
            let (master, len) = new_password().await?;
            let login_hash = if file_login {
                let mut password = SecretPage::new(4096)?;
                let len = prompt_offline(&mut password, "Synthetic HTTP password: ", 4095).await?;
                Some(crate::auth::hash_password(std::str::from_utf8(
                    &password[..len],
                )?)?)
            } else {
                None
            };
            key_store::init_fixture(
                &data,
                &master[..len],
                selected.unwrap_or(Profile::DEFAULT_ENVELOPE),
                login_hash.as_deref(),
            )?;
            println!("Offline key-management fixture created");
            return Ok(());
        }
        let store = key_store::Fixture::open(&data)?;
        let (password, len) = read_master("Current master password: ").await?;
        let password = &password[..len];
        match command {
            "verify-master-password" => {
                println!("Verified generation {}", store.verify(password)?)
            }
            "change-master-password" => {
                // Confirm authorization before collecting the replacement password.
                store.verify(password)?;
                let (replacement, len) = new_password().await?;
                store.change_password(password, &replacement[..len], selected)?;
                println!("Master password changed");
            }
            "rotate-rfs-key" => {
                let generation = store.rotate(password, &backup.ok_or(HELP)?, resume)?;
                println!("Active generation {generation}");
            }
            _ => return Err(HELP.into()),
        }
        Ok(())
    };
    tokio::select! {
        biased;
        _ = term.recv() => Err("Key command interrupted".into()),
        _ = interrupt.recv() => Err("Key command interrupted".into()),
        result = operation => result,
    }
}

fn usage() -> Result<libc::rusage> {
    let mut usage = std::mem::MaybeUninit::uninit();
    // getrusage initializes usage on success.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { usage.assume_init() })
}

fn cpu(usage: &libc::rusage) -> f64 {
    [usage.ru_utime, usage.ru_stime]
        .into_iter()
        .map(|t| t.tv_sec as f64 + t.tv_usec as f64 / 1e6)
        .sum()
}

fn sample(profile: Profile) -> Result<()> {
    let mut salt = [0; 16];
    random(&mut salt)?;
    let before = usage()?;
    let start = Instant::now();
    drop(std::hint::black_box(
        profile.derive(b"RFS-035 synthetic benchmark input", &salt)?,
    ));
    let seconds = start.elapsed().as_secs_f64();
    let after = usage()?;
    println!(
        "{seconds:.9} {:.6} {}",
        cpu(&after) - cpu(&before),
        after.ru_maxrss
    );
    Ok(())
}

fn benchmark(repeats: usize) -> Result<()> {
    let executable = std::env::current_exe()?;
    println!("profile,memory_mib,passes,lanes,sample,seconds,cpu_seconds,peak_rss_kib");
    for name in ["standard", "strong", "hardened"] {
        let mib = profile(name)?.memory_kib() / 1024;
        let mut durations = Vec::new();
        for i in 0..=repeats {
            let result = Command::new(&executable)
                .args(["__argon2-sample", name])
                .output()?;
            if !result.status.success() {
                return Err(
                    format!("Argon2id sample failed for {name}. No fallback was used").into(),
                );
            }
            let output = String::from_utf8(result.stdout)?;
            let fields: Vec<_> = output.split_whitespace().collect();
            let [duration, cpu, peak] = fields.as_slice() else {
                return Err("Invalid sample result".into());
            };
            if i > 0 {
                println!("{name},{mib},3,4,{i},{duration},{cpu},{peak}");
                durations.push(duration.parse::<f64>()?);
            }
        }
        durations.sort_by(f64::total_cmp);
        let median = (durations[(repeats - 1) / 2] + durations[repeats / 2]) / 2.0;
        eprintln!(
            "{name}: min {:.3} s, median {median:.3} s, max {:.3} s",
            durations[0],
            durations[repeats - 1]
        );
    }
    Ok(())
}
