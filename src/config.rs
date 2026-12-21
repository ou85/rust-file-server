use std::path::PathBuf;

#[derive(Debug)]
pub enum ConfigError {
    Arguments(String),
    Environment {
        name: &'static str,
        source: std::env::VarError,
    },
    ExecutablePath(std::io::Error),
    MissingExecutableDirectory,
    InvalidPort(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Arguments(message) => f.write_str(message),
            Self::Environment { name, .. } => write!(
                f,
                "Set {name} to a valid UTF-8 value before starting the server"
            ),
            Self::ExecutablePath(error) => {
                write!(f, "Could not determine executable path: {error}")
            }
            Self::MissingExecutableDirectory => {
                f.write_str("Executable path has no parent directory")
            }
            Self::InvalidPort(value) => write!(
                f,
                "PORT must be an integer between 0 and 65535; received {value:?}"
            ),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Environment { source, .. } => Some(source),
            Self::ExecutablePath(error) => Some(error),
            _ => None,
        }
    }
}

pub fn server_args(args: &[String]) -> Result<(PathBuf, String, Option<PathBuf>), ConfigError> {
    let mut local_only = false;
    let mut data_dir = None;
    let mut socket = None;
    let mut index = 0;

    while index < args.len() {
        match args[index].as_str() {
            "--local" => local_only = true,
            "--socket" if socket.is_none() => {
                index += 1;
                socket = Some(PathBuf::from(
                    args.get(index)
                        .filter(|path| !path.is_empty())
                        .ok_or_else(|| ConfigError::Arguments("--socket requires a path".into()))?,
                ));
            }
            "--data-dir" if data_dir.is_none() => {
                index += 1;
                let value = args
                    .get(index)
                    .filter(|path| !path.is_empty())
                    .ok_or_else(|| {
                        ConfigError::Arguments("--data-dir requires a directory path".into())
                    })?;
                data_dir = Some(PathBuf::from(value));
            }
            "--help" | "-h" => return Err(ConfigError::Arguments(usage())),
            option => {
                return Err(ConfigError::Arguments(format!(
                    "Unknown option: {option}\n\n{}",
                    usage()
                )));
            }
        }
        index += 1;
    }

    let data_dir = match data_dir {
        Some(path) => path,
        None => std::env::var_os("RFS_DATA_DIR")
            .map(PathBuf::from)
            .map(Ok)
            .unwrap_or_else(default_data_dir)?,
    };

    Ok((data_dir, bind_address(local_only)?, socket))
}

pub fn recovery_data_dir(args: &[String]) -> Result<PathBuf, ConfigError> {
    match args {
        [] => std::env::var_os("RFS_DATA_DIR")
            .map(PathBuf::from)
            .map(Ok)
            .unwrap_or_else(default_data_dir),
        [flag, path] if flag == "--data-dir" && !path.is_empty() => Ok(PathBuf::from(path)),
        _ => Err(ConfigError::Arguments("Expected [--data-dir PATH]".into())),
    }
}

fn bind_address(local_only: bool) -> Result<String, ConfigError> {
    let dotenv = default_data_dir()?.with_file_name(".env");
    bind_address_from(local_only, &dotenv)
}

fn bind_address_from(local_only: bool, dotenv: &std::path::Path) -> Result<String, ConfigError> {
    let port = match std::env::var("PORT") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => dotenvy::from_path_iter(dotenv)
            .ok()
            .and_then(|mut entries| {
                entries.find_map(|entry| {
                    let (name, value) = entry.ok()?;
                    (name == "PORT").then_some(value)
                })
            })
            .unwrap_or_else(|| "3000".to_owned()),
        Err(source) => {
            return Err(ConfigError::Environment {
                name: "PORT",
                source,
            });
        }
    };
    Ok(format_bind_address(local_only, parse_port(port)?))
}

fn format_bind_address(local_only: bool, port: u16) -> String {
    let host = if local_only { "127.0.0.1" } else { "0.0.0.0" };
    format!("{host}:{port}")
}

fn parse_port(value: String) -> Result<u16, ConfigError> {
    value.parse().map_err(|_| ConfigError::InvalidPort(value))
}

fn default_data_dir() -> Result<PathBuf, ConfigError> {
    let executable = std::env::current_exe().map_err(ConfigError::ExecutablePath)?;
    let executable_dir = executable
        .parent()
        .ok_or(ConfigError::MissingExecutableDirectory)?;
    Ok(executable_dir.join("data"))
}

pub fn usage() -> String {
    format!(
        "Usage: {} [--local] [--data-dir <PATH>] [--socket PATH]\n\n\
         By default the server listens on 0.0.0.0 and stores data next to the executable.\n\
         --local            listen only on 127.0.0.1\n\
         --data-dir <PATH>  data directory (also configurable with RFS_DATA_DIR)\n\
         --socket PATH      Unix control socket (default data/control.sock)\n\
         init [--data-dir PATH] [--resume]  initialize an absent RFS2 data directory\n\
         list-users [--data-dir PATH]  list local accounts\n\
         reset-password USERNAME [--data-dir PATH]  reset an account password offline\n\n\
         verify --full [--data-dir PATH]  verify RFS2 storage offline\n\
         argon2-bench [--repeats N]  measure synthetic Argon2id profiles\n\
         key-fixture-init | verify-master-password | change-master-password | rotate-rfs-key\n\
         serve-rfs2-fixture  loopback test runtime\n\
         status | unlock | lock  local RFS2 control\n\
         Run key and control commands with --help for fixture usage.",
        std::env::args().next().unwrap_or_else(|| "rfs".to_string())
    )
}

#[cfg(test)]
mod tests {
    use super::{ConfigError, bind_address_from, parse_port};

    #[test]
    fn invalid_configuration_has_actionable_errors() {
        for value in ["bad", "65536", "-1"] {
            let error = parse_port(value.into()).unwrap_err();
            assert!(matches!(error, ConfigError::InvalidPort(_)));
            assert!(error.to_string().contains("PORT must be an integer"));
        }
        let error = ConfigError::Environment {
            name: "PORT",
            source: std::env::VarError::NotPresent,
        };
        assert!(error.to_string().contains("Set PORT"));
    }

    #[test]
    fn runtime_port_reads_synthetic_dotenv_with_os_precedence() {
        const EXPECTED: &str = "RFS_TEST_EXPECTED_ADDRESS";
        if let Some(expected) = std::env::var_os(EXPECTED) {
            assert_eq!(
                bind_address_from(true, std::path::Path::new(".env")).unwrap(),
                expected.to_str().unwrap()
            );
            assert!(std::env::var_os("RFS_TEST_DOTENV_ONLY").is_none());
            return;
        }
        let dir = std::env::temp_dir().join(format!("rfs-dotenv-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join(".env"),
            "PORT='41414'\nRFS_TEST_DOTENV_ONLY=synthetic\n",
        )
        .unwrap();
        for (port, expected) in [
            (None, "127.0.0.1:41414"),
            (Some("42424"), "127.0.0.1:42424"),
        ] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .current_dir(&dir)
                .args([
                    "--exact",
                    "config::tests::runtime_port_reads_synthetic_dotenv_with_os_precedence",
                ])
                .env(EXPECTED, expected)
                .env_remove("PORT")
                .env_remove("RFS_TEST_DOTENV_ONLY");
            if let Some(port) = port {
                child.env("PORT", port);
            }
            let output = child.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_flag_binds_loopback() {
        assert_eq!(super::format_bind_address(true, 3000), "127.0.0.1:3000");
    }

    #[test]
    fn network_default_binds_all_interfaces() {
        assert_eq!(super::format_bind_address(false, 3000), "0.0.0.0:3000");
    }
}
