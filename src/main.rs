mod auth;
mod config;
#[allow(
    dead_code,
    reason = "Shared account and GUI request models for RFS2 integration"
)]
mod domain;
mod init_cli;
mod key_cli;
mod key_store;
mod metadata;
mod terminal_output;
mod tools;
mod unlock;
mod web;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|command| command == "verify") {
        return match verify(&args[2..]).await {
            Ok(code) => std::process::ExitCode::from(code),
            Err(error) => {
                tracing::error!(%error, "Verification did not complete");
                std::process::ExitCode::from(2)
            }
        };
    }
    match run(args).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %error, "Application failed");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn verify(args: &[String]) -> Result<u8, Box<dyn std::error::Error>> {
    const USAGE: &str = "Usage: rust-file-server verify --full [--data-dir PATH]";
    if matches!(args, [option] if option == "--help" || option == "-h") {
        println!("{USAGE}");
        return Ok(0);
    }
    let (option, rest) = args.split_first().ok_or(USAGE)?;
    if option != "--full" {
        return Err(USAGE.into());
    }
    let data = config::recovery_data_dir(rest)?;
    use rust_file_server::secure_memory::{self, SecretPage};
    secure_memory::configure(true)?;
    let fixture = tokio::task::spawn_blocking(move || {
        key_store::files::OfflineStore::open(&data).map_err(|error| error.to_string())
    })
    .await??;
    let mut secret = SecretPage::new(1026)?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let len = tokio::select! {
        result = tools::password::prompt_master_into(&mut secret) => result?,
        _ = term.recv() => return Err("Verification interrupted".into()),
        _ = interrupt.recv() => return Err("Verification interrupted".into()),
    };
    // A single blocking worker owns the key and fixture for the entire pass.
    // On interruption, the OS can terminate safely because the scan is read-only.
    let worker = tokio::task::spawn_blocking(move || {
        let ring = fixture.unlock(&secret[..len]);
        drop(secret);
        ring.and_then(|ring| fixture.verify(&ring))
            .map_err(|error| error.to_string())
    });
    tokio::select! {
        result = worker => Ok(result??),
        _ = term.recv() => std::process::exit(2),
        _ = interrupt.recv() => std::process::exit(2),
    }
}

async fn run(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(command) = args.get(1).filter(|arg| unlock::handles(arg)) {
        return unlock::run(command, &args[2..]).await;
    }
    if let Some(command) = args.get(1).filter(|arg| key_cli::handles(arg)) {
        return key_cli::run(command, &args[2..]).await;
    }

    if matches!(args.get(1).map(String::as_str), Some("--help") | Some("-h")) {
        println!("{}", config::usage());
        return Ok(());
    }

    match args.get(1).map(|s| s.as_str()) {
        Some("list-users") => {
            let fixture =
                key_store::Fixture::open_runtime(&config::recovery_data_dir(&args[2..])?)?;
            let store = fixture.accounts();
            for user in store.list_users()? {
                let role = match user.role {
                    domain::UserRole::Admin => "admin",
                    domain::UserRole::User => "user",
                };
                let status = if user.deletion_pending {
                    "deletion pending"
                } else if user.active {
                    "active"
                } else {
                    "inactive"
                };
                println!("{}\t{}\t{}", user.username, role, status);
            }
        }
        Some("reset-password") => {
            let username = args
                .get(2)
                .ok_or("Usage: reset-password USERNAME [--data-dir PATH]")?;
            let fixture =
                key_store::Fixture::open_runtime(&config::recovery_data_dir(&args[3..])?)?;
            let store = fixture.accounts();
            let mut user = store
                .get_user_by_username(username)?
                .ok_or("User not found")?;
            if user.deletion_pending {
                return Err("Cannot reset a user pending deletion".into());
            }
            let password = tools::password::prompt_hidden("New password: ")?;
            let confirmation = tools::password::prompt_hidden("Repeat new password: ")?;
            reset_account_password(&store, &mut user, &password, &confirmation)?;
            println!("Password reset successfully");
        }
        Some("init") => init_cli::run(&args[2..]).await?,
        _ => {
            unlock::serve_production(&args[1..]).await?;
        }
    }

    Ok(())
}

fn reset_account_password(
    store: &metadata::MetadataStore<'_>,
    user: &mut domain::UserAccount,
    password: &str,
    confirmation: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if user.deletion_pending {
        return Err("Cannot reset a user pending deletion".into());
    }
    if password != confirmation {
        return Err("Passwords do not match".into());
    }
    user.password_hash = auth::hash_password(password)?;
    user.password_change_required = false;
    store.update_account(user, None)
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[tokio::test]
    async fn normal_startup_preserves_legacy_and_missing_storage() {
        let root = std::env::temp_dir().join(format!("rfs039-legacy-{}", uuid::Uuid::new_v4()));
        let args = vec![
            "rust-file-server".to_owned(),
            "--local".to_owned(),
            "--data-dir".to_owned(),
            root.to_string_lossy().into_owned(),
        ];
        assert!(key_store::Fixture::open_runtime(&root).is_err());
        assert!(!root.exists());
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        std::fs::create_dir(root.join("blobs")).unwrap();
        let db = root.join("metadata.redb");
        drop(redb::Database::create(&db).unwrap());
        let before = std::fs::read(&db).unwrap();
        let error = run(args).await.unwrap_err();
        assert!(error.to_string().contains("Legacy RFS1"), "{error}");
        assert_eq!(std::fs::read(&db).unwrap(), before);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 2);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn offline_reset_preserves_rfs2_envelopes_and_ciphertext() {
        use key_store::files::Files;
        use rust_file_server::rfs2_keys::Profile;
        use std::sync::Arc;
        let dir = std::env::temp_dir().join(format!("rfs2-reset-{}", uuid::Uuid::new_v4()));
        let master = b"synthetic account recovery master password";
        let hash = auth::hash_password("old-password").unwrap();
        key_store::init_fixture(&dir, master, Profile::STANDARD, Some(&hash)).unwrap();
        let (files, fixture) = Files::start(key_store::Fixture::open(&dir).unwrap(), true).unwrap();
        let files = Arc::new(files);
        let account = fixture
            .accounts()
            .get_user_by_username("synthetic-active")
            .unwrap()
            .unwrap();
        let other = fixture
            .accounts()
            .get_user_by_username("synthetic-inactive")
            .unwrap()
            .unwrap();
        let id = uuid::Uuid::new_v4();
        let key = fixture.unlock_key(master).unwrap();
        let mut upload = files.begin_upload(&key, &account.id, id, None).unwrap();
        upload.push(b"RFS2 account recovery fixture").unwrap();
        upload.finish(|| false, None).unwrap();
        let (blob, before) = {
            let blob = std::fs::read_dir(dir.join("rfs2-blobs"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let before = std::fs::read(&blob).unwrap();
            (blob, before)
        };
        assert!(key_store::Fixture::open_runtime(&dir).is_err());
        drop(files);
        drop(fixture);
        let fixture = key_store::Fixture::open_runtime(&dir).unwrap();
        let store = fixture.accounts();
        let mut user = store
            .get_user_by_username(&account.username)
            .unwrap()
            .unwrap();
        assert!(reset_account_password(&store, &mut user, "new-password", "different").is_err());
        assert!(reset_account_password(&store, &mut user, "short", "short").is_err());
        reset_account_password(&store, &mut user, "new-password", "new-password").unwrap();
        let saved = store.get_user(&account.id).unwrap().unwrap();
        assert_eq!(saved.encrypted_data_key, account.encrypted_data_key);
        assert_eq!(saved.auth_version, account.auth_version + 1);
        assert!(auth::verify_password("new-password", &saved));
        assert!(!auth::verify_password("old-password", &saved));
        let mut pending = store.get_user(&other.id).unwrap().unwrap();
        assert!(
            reset_account_password(&store, &mut pending, "new-password", "new-password").is_err()
        );
        assert_eq!(
            serde_json::to_value(pending).unwrap(),
            serde_json::to_value(other).unwrap()
        );
        assert_eq!(std::fs::read(&blob).unwrap(), before);
        let (files, _fixture) = Files::start(fixture, false).unwrap();
        let (mut reader, _) = files.open_file(&key, &saved.id, id).unwrap().unwrap();
        let mut buffer = zeroize::Zeroizing::new(Vec::new());
        reader.read_block(0, &mut buffer).unwrap();
        assert_eq!(&buffer[..], b"RFS2 account recovery fixture");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
