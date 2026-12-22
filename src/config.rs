use axum::http::uri::Authority;
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
};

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
    InvalidPublicOrigin,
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
            Self::InvalidPublicOrigin => f.write_str(
                "PUBLIC_ORIGIN must be an HTTPS origin such as https://files.example.com:8443, with no credentials, path, query or fragment",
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

#[derive(Debug)]
pub struct HttpConfig {
    pub address: String,
    pub public_origin: Option<PublicOrigin>,
}

impl HttpConfig {
    pub fn new(local_only: bool, port: u16, public_origin: Option<PublicOrigin>) -> Self {
        Self {
            address: format_bind_address(local_only || public_origin.is_some(), port),
            public_origin,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PublicOrigin(Authority);

impl PublicOrigin {
    pub fn parse(value: &str) -> Result<Self, ConfigError> {
        let (scheme, value) = value
            .split_once("://")
            .ok_or(ConfigError::InvalidPublicOrigin)?;
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(ConfigError::InvalidPublicOrigin);
        }
        let authority = parse_authority(value).ok_or(ConfigError::InvalidPublicOrigin)?;
        if !valid_origin_host(authority.host()) {
            return Err(ConfigError::InvalidPublicOrigin);
        }
        Ok(Self(authority))
    }

    pub fn authority(&self) -> &Authority {
        &self.0
    }
}

pub(crate) fn parse_authority(value: &str) -> Option<Authority> {
    let authority: Authority = value.parse().ok()?;
    if value.contains('@')
        || authority.host().is_empty()
        || (authority.host() != authority.as_str() && authority.port_u16().is_none())
    {
        return None;
    }
    Some(authority)
}

fn valid_origin_host(host: &str) -> bool {
    if let Some(ip) = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        return ip.parse::<Ipv6Addr>().is_ok();
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    host.len() <= 253
        && host
            .rsplit('.')
            .next()
            .is_some_and(|label| !label.bytes().all(|byte| byte.is_ascii_digit()))
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub fn server_args(args: &[String]) -> Result<(PathBuf, HttpConfig, Option<PathBuf>), ConfigError> {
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

    let dotenv = default_data_dir()?.with_file_name(".env");
    Ok((data_dir, http_config_from(local_only, &dotenv)?, socket))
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

fn http_config_from(local_only: bool, dotenv: &Path) -> Result<HttpConfig, ConfigError> {
    let port = setting("PORT", dotenv)?.unwrap_or_else(|| "3000".to_owned());
    Ok(HttpConfig::new(
        local_only,
        parse_port(port)?,
        public_origin_from(dotenv)?,
    ))
}

pub fn public_origin() -> Result<Option<PublicOrigin>, ConfigError> {
    public_origin_from(&default_data_dir()?.with_file_name(".env"))
}

fn public_origin_from(dotenv: &Path) -> Result<Option<PublicOrigin>, ConfigError> {
    setting("PUBLIC_ORIGIN", dotenv)?
        .as_deref()
        .map(PublicOrigin::parse)
        .transpose()
}

fn setting(name: &'static str, dotenv: &Path) -> Result<Option<String>, ConfigError> {
    match std::env::var(name) {
        Ok(value) => return Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => {}
        Err(source) => {
            return Err(ConfigError::Environment { name, source });
        }
    }
    if let Ok(entries) = dotenvy::from_path_iter(dotenv) {
        for entry in entries {
            match entry {
                Ok((key, value)) if key == name => return Ok(Some(value)),
                Err(dotenvy::Error::LineParse(line, _)) if name == "PUBLIC_ORIGIN" => {
                    let line = line.trim_start();
                    let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
                    if line
                        .split(|ch: char| ch == '=' || ch.is_whitespace())
                        .next()
                        == Some(name)
                    {
                        return Err(ConfigError::InvalidPublicOrigin);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(None)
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
         PUBLIC_ORIGIN=https://HOST[:PORT] requires loopback behind an HTTPS proxy.\n\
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
    use super::{ConfigError, PublicOrigin, http_config_from, parse_port};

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
    fn runtime_http_config_reads_dotenv_with_os_precedence() {
        const EXPECTED: &str = "RFS_TEST_EXPECTED_ADDRESS";
        if let Some(expected) = std::env::var_os(EXPECTED) {
            let config = http_config_from(false, std::path::Path::new(".env"));
            if expected == "invalid" {
                assert!(matches!(config, Err(ConfigError::InvalidPublicOrigin)));
            } else {
                let config = config.unwrap();
                assert_eq!(config.address, expected.to_str().unwrap());
                assert_eq!(
                    config
                        .public_origin
                        .as_ref()
                        .map(|origin| origin.authority().as_str()),
                    std::env::var("RFS_TEST_EXPECTED_ORIGIN").ok().as_deref()
                );
            }
            assert!(std::env::var_os("RFS_TEST_DOTENV_ONLY").is_none());
            return;
        }
        let dir = std::env::temp_dir().join(format!("rfs-dotenv-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        for (dotenv_origin, port, os_origin, expected, origin) in [
            ("", None, None, "0.0.0.0:41414", None),
            (
                "PUBLIC_ORIGIN='https://files.example:8443'\n",
                None,
                None,
                "127.0.0.1:41414",
                Some("files.example:8443"),
            ),
            (
                "PUBLIC_ORIGIN=http://invalid.example\n",
                Some("42424"),
                Some("https://proxy.example"),
                "127.0.0.1:42424",
                Some("proxy.example"),
            ),
            (
                "PUBLIC_ORIGIN=https://files.example\n",
                None,
                Some(""),
                "invalid",
                None,
            ),
            (
                "PUBLIC_ORIGIN='https://files.example\n",
                None,
                None,
                "invalid",
                None,
            ),
        ] {
            std::fs::write(
                dir.join(".env"),
                format!("PORT='41414'\nRFS_TEST_DOTENV_ONLY=synthetic\n{dotenv_origin}"),
            )
            .unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .current_dir(&dir)
                .args([
                    "--exact",
                    "config::tests::runtime_http_config_reads_dotenv_with_os_precedence",
                ])
                .env(EXPECTED, expected)
                .env_remove("PORT")
                .env_remove("PUBLIC_ORIGIN")
                .env_remove("RFS_TEST_EXPECTED_ORIGIN")
                .env_remove("RFS_TEST_DOTENV_ONLY");
            if let Some(port) = port {
                child.env("PORT", port);
            }
            if let Some(os_origin) = os_origin {
                child.env("PUBLIC_ORIGIN", os_origin);
            }
            if let Some(origin) = origin {
                child.env("RFS_TEST_EXPECTED_ORIGIN", origin);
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
    fn public_origin_requires_an_https_host_and_optional_port_only() {
        for valid in [
            "https://files.example",
            "https://127.0.0.1:8443",
            "https://[::1]",
            "https://node.tailnet.ts.net",
        ] {
            assert!(PublicOrigin::parse(valid).is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "http://files.example",
            "files.example",
            "https://",
            "https://files.example/",
            "https://files.example?x",
            "https://files.example#x",
            "https://user@files.example",
            "https://files.example:65536",
            "https://files.example:",
            "https://bad..example",
            "https://[not-ipv6]",
            "https://999.999.999.999",
        ] {
            assert!(
                matches!(
                    PublicOrigin::parse(invalid),
                    Err(ConfigError::InvalidPublicOrigin)
                ),
                "{invalid}"
            );
        }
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
