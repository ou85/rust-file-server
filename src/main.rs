mod app;
mod auth;
mod blob_store;
mod config;
mod crypto;
mod domain;
mod key_cli;
mod key_store;
mod metadata;
mod tools;
mod unlock;
mod web;

use app::App;
use std::sync::Arc;
use tools::hashgen;
use tools::keygen;
use web::create_router;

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
        return key_cli::run(command, &args[2..]);
    }
    if !matches!(
        args.get(1).map(String::as_str),
        Some("list-users" | "reset-password")
    ) {
        dotenvy::dotenv().ok();
    }

    if matches!(args.get(1).map(String::as_str), Some("--help") | Some("-h")) {
        println!("{}", config::usage());
        return Ok(());
    }

    match args.get(1).map(|s| s.as_str()) {
        Some("keygen") => {
            keygen::run(32);
        }
        Some("hashgen") => {
            hashgen::run(None)?;
        }
        Some("list-users") => {
            let path = config::recovery_data_dir(&args[2..])?.join("metadata.redb");
            let store = metadata::MetadataStore::open_existing(&path)?;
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
            let path = config::recovery_data_dir(&args[3..])?.join("metadata.redb");
            let store = metadata::MetadataStore::open_existing(&path)?;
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
        Some("init") => {
            let config = config::Config::from_args(&args[2..])?;
            print!("Administrator username [admin]: ");
            use std::io::{self, Write};
            io::stdout().flush()?;
            let mut username = String::new();
            io::stdin().read_line(&mut username)?;
            let username = match username.trim() {
                "" => "admin",
                username => username,
            };
            let password = tools::password::prompt(format!(
                "Administrator password (minimum {} characters): ",
                auth::MIN_PASSWORD_LEN
            ))?;
            let confirmation = tools::password::prompt("Repeat administrator password: ")?;
            if password != confirmation {
                return Err("Passwords do not match".into());
            }
            App::initialize(&config, username, &password)?;
            println!("Initialization complete. Start the server with `rfs`.");
        }
        Some("demo") => {
            let config = config::Config::from_args(&args[2..])?;
            let app = App::new(config)?;
            app.demo("README.md")?;
        }
        _ => {
            let config = config::Config::from_args(&args[1..])?;
            let state = Arc::new(App::new(config)?);
            let router = create_router(state.clone());
            let addr = state.config.bind_address.clone();
            let listener = tokio::net::TcpListener::bind(&addr).await?;
            app::App::print_banner(&addr, &state.config.metadata_path)?;
            axum::serve(listener, router).await?;
        }
    }

    Ok(())
}

fn reset_account_password(
    store: &metadata::MetadataStore,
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
    store.update_account(user)
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use aes_gcm::{Nonce, aead::Aead};
    use domain::{UserAccount, UserRole};

    #[test]
    fn offline_reset_preserves_accounts_and_encrypted_files() {
        let dir = std::env::temp_dir().join(format!("rfs-recovery-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("metadata.redb");
        assert!(metadata::MetadataStore::open_existing(&path).is_err());
        assert!(!path.exists());
        let config = config::Config {
            data_dir: dir.clone(),
            blobs_dir: dir.join("blobs"),
            tmp_dir: dir.join("tmp"),
            metadata_path: path.clone(),
            encryption_key: String::new(),
            bind_address: String::new(),
        };
        let store = metadata::MetadataStore::new(&config).unwrap();
        assert!(
            metadata::MetadataStore::open_existing(&path)
                .err()
                .unwrap()
                .to_string()
                .contains("busy")
        );
        let crypto = crypto::Crypto::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        let mut user = UserAccount {
            id: "admin-id".into(),
            username: "admin".into(),
            role: UserRole::Admin,
            password_hash: auth::hash_password("old-password").unwrap(),
            auth_version: 1,
            active: false,
            deletion_pending: false,
            password_change_required: true,
            encrypted_data_key: crypto.create_wrapped_user_key().unwrap(),
        };
        let mut other = user.clone();
        other.id = "other-id".into();
        other.username = "other".into();
        store.create_user(&user).unwrap();
        store.create_user(&other).unwrap();
        let encrypted = crypto
            .for_wrapped_user_key(&user.encrypted_data_key)
            .unwrap()
            .encrypt_chunked("file", b"content")
            .unwrap();
        let original_key = user.encrypted_data_key.clone();
        drop(store);
        let store = metadata::MetadataStore::open_existing(&path).unwrap();
        assert_eq!(store.list_users().unwrap().len(), 2);
        assert!(store.get_user_by_username("missing").unwrap().is_none());
        assert!(reset_account_password(&store, &mut user, "new-password", "different").is_err());
        assert!(reset_account_password(&store, &mut user, "short", "short").is_err());
        reset_account_password(&store, &mut user, "new-password", "new-password").unwrap();
        let saved = store.get_user_by_username("admin").unwrap().unwrap();
        assert_eq!(saved.id, "admin-id");
        assert_eq!(saved.role, UserRole::Admin);
        assert!(!saved.active && !saved.password_change_required);
        assert_eq!(saved.auth_version, 2);
        assert_eq!(saved.encrypted_data_key, original_key);
        assert!(!auth::verify_password("old-password", &saved));
        assert!(auth::verify_password("new-password", &saved));
        assert_eq!(
            serde_json::to_value(store.get_user("other-id").unwrap().unwrap()).unwrap(),
            serde_json::to_value(other).unwrap()
        );
        let user_crypto = crypto
            .for_wrapped_user_key(&saved.encrypted_data_key)
            .unwrap();
        let (offset, _, cipher) = user_crypto.parse_cipher("file", &encrypted).unwrap();
        let nonce = Nonce::try_from(&encrypted[offset..offset + 12]).unwrap();
        assert_eq!(
            cipher.decrypt(&nonce, &encrypted[offset + 12..]).unwrap(),
            b"content"
        );
        user.deletion_pending = true;
        store.update_account(&mut user).unwrap();
        let mut user = store.get_user_by_username("admin").unwrap().unwrap();
        assert!(reset_account_password(&store, &mut user, "new-password", "new-password").is_err());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
