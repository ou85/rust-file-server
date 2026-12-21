use crate::{auth, key_store::initialization::Initializer, tools::password};
use rust_file_server::secure_memory::{self, SecretPage};
use std::{error::Error, path::PathBuf};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const USAGE: &str = "Usage: rust-file-server init [--data-dir PATH] [--resume]";

pub async fn run(args: &[String]) -> Result<()> {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let mut path = None;
    let mut resume = false;
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--data-dir" if path.is_none() => {
                path = Some(PathBuf::from(
                    args.next()
                        .filter(|path| !path.is_empty() && !path.starts_with('-'))
                        .ok_or(USAGE)?,
                ));
            }
            "--resume" if !resume => resume = true,
            _ => return Err(USAGE.into()),
        }
    }
    let path = match path {
        Some(path) => path,
        None => crate::config::recovery_data_dir(&[])?,
    };
    secure_memory::configure(true)?;
    let initializer = Initializer::open(&path, resume)?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let (master, master_len, administrator) = tokio::select! {
        result = credentials(resume) => result?,
        _ = term.recv() => return Err("Initialization interrupted".into()),
        _ = interrupt.recv() => return Err("Initialization interrupted".into()),
    };
    // Complete any durability work that has started. The worker owns all input
    // buffers, so prompting cancellation never leaves plaintext in a file.
    tokio::task::spawn_blocking(move || {
        let result = if let Some((username, password, len)) = administrator {
            let hash = auth::hash_password(
                std::str::from_utf8(&password[..len]).expect("validated terminal UTF-8"),
            );
            drop(password);
            hash.and_then(|hash| initializer.initialize(&master[..master_len], &username, hash))
        } else {
            initializer.recover(&master[..master_len])
        };
        result.map_err(|error| error.to_string())
    })
    .await??;
    println!("RFS2 initialization complete. Start the server in Locked state.");
    Ok(())
}

async fn confirmed(
    buffer: &mut SecretPage,
    label: &str,
    repeat: &str,
    minimum: usize,
) -> Result<usize> {
    let length = password::prompt_into(buffer, label, true).await?;
    let mut confirmation = SecretPage::new(1026)?;
    let confirmed = password::prompt_into(&mut confirmation, repeat, true).await?;
    if buffer[..length] != confirmation[..confirmed] {
        return Err("Passwords do not match".into());
    }
    if length < minimum {
        return Err(format!("Password must contain at least {minimum} UTF-8 bytes").into());
    }
    Ok(length)
}

async fn credentials(
    resume: bool,
) -> Result<(SecretPage, usize, Option<(String, SecretPage, usize)>)> {
    let mut master = SecretPage::new(1026)?;
    if resume {
        let length = password::prompt_master_into(&mut master).await?;
        return Ok((master, length, None));
    }
    let master_len = confirmed(
        &mut master,
        "New master password: ",
        "Repeat new master password: ",
        16,
    )
    .await?;
    let mut name = [0; 1026];
    let length = password::prompt_into(&mut name, "Administrator username: ", false).await?;
    let username = std::str::from_utf8(&name[..length])?.to_owned();
    auth::validate_username(&username)?;
    let mut admin = SecretPage::new(1026)?;
    let admin_len = confirmed(
        &mut admin,
        "New administrator password: ",
        "Repeat new administrator password: ",
        auth::MIN_PASSWORD_LEN,
    )
    .await?;
    if master[..master_len] == admin[..admin_len] {
        return Err("Administrator and master passwords must differ".into());
    }
    Ok((master, master_len, Some((username, admin, admin_len))))
}
