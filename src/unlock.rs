use crate::{
    auth::{Session, SessionStore},
    config::HttpConfig,
    key_store::{Fixture, files::Files},
};
use axum::{
    Router,
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use rust_file_server::{
    rfs2_keys::SecretKey,
    secure_memory::{self, SecretPage},
};
use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::{self, IsTerminal},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener, UnixStream},
    sync::watch,
    task::JoinSet,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Locked,
    Unlocking,
    Unlocked,
    Locking,
    Shutdown,
}

struct Lifecycle {
    phase: Phase,
    key: Option<Arc<SecretKey>>,
    scrub_started: bool,
    bodies: watch::Sender<()>,
    operations: watch::Sender<()>,
}

struct Gate {
    lifecycle: Mutex<Lifecycle>,
    sessions: SessionStore,
}

pub(crate) struct Mutation<'a> {
    gate: &'a Gate,
    token: &'a str,
    pub(crate) session: &'a Session,
}

#[derive(Debug)]
pub(crate) enum MutationDenied {
    Revoked,
    Locked,
}

impl std::fmt::Display for MutationDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Revoked => "Session authorization changed",
            Self::Locked => "Storage is locking or locked",
        })
    }
}

impl Error for MutationDenied {}

impl Mutation<'_> {
    pub(crate) fn check_session(&self) -> Result<()> {
        if !self.gate.sessions.is_live(self.token) {
            return Err(MutationDenied::Revoked.into());
        }
        Ok(())
    }

    pub(crate) fn commit(&self, tx: redb::WriteTransaction) -> Result<()> {
        // The caller already owns the Redb writer. Never wait for a writer
        // under this guard, which pairs the commit with lock and logout.
        let state = self.gate.lifecycle.lock().unwrap();
        if state.phase != Phase::Unlocked {
            return Err(MutationDenied::Locked.into());
        }
        self.check_session()?;
        tx.commit()?;
        Ok(())
    }
}

impl Gate {
    fn new() -> Self {
        Self {
            lifecycle: Mutex::new(Lifecycle {
                phase: Phase::Locked,
                key: None,
                scrub_started: false,
                bodies: watch::channel(()).0,
                operations: watch::channel(()).0,
            }),
            sessions: SessionStore::new(),
        }
    }

    fn phase(&self) -> Phase {
        self.lifecycle.lock().unwrap().phase
    }
    fn begin_unlock(&self) -> bool {
        let mut state = self.lifecycle.lock().unwrap();
        if state.phase != Phase::Locked {
            return false;
        }
        state.phase = Phase::Unlocking;
        true
    }

    fn finish_unlock(&self, key: Option<SecretKey>) -> bool {
        let mut state = self.lifecycle.lock().unwrap();
        if state.phase != Phase::Unlocking {
            return false;
        }
        state.phase = if key.is_some() {
            Phase::Unlocked
        } else {
            Phase::Locked
        };
        state.key = key.map(Arc::new);
        state.scrub_started = false;
        state.phase == Phase::Unlocked
    }

    fn admit(&self) -> Option<watch::Receiver<()>> {
        let state = self.lifecycle.lock().unwrap();
        (state.phase == Phase::Unlocked).then(|| state.operations.subscribe())
    }

    async fn close(&self, shutdown: bool) -> io::Result<bool> {
        let operations = {
            let mut state = self.lifecycle.lock().unwrap();
            if !shutdown {
                match state.phase {
                    Phase::Locked => return Ok(true),
                    Phase::Unlocked => {}
                    _ => return Ok(false),
                }
            }
            state.phase = if shutdown {
                Phase::Shutdown
            } else {
                Phase::Locking
            };
            self.sessions.revoke_all();
            state.operations.send_replace(());
            state.bodies.send_replace(());
            state.operations.clone()
        };
        if tokio::time::timeout(DRAIN_TIMEOUT, operations.closed())
            .await
            .is_err()
        {
            eprintln!("Protected operations did not drain. Exiting without acknowledging Locked.");
            std::process::exit(1);
        }
        let mut state = self.lifecycle.lock().unwrap();
        drop(state.key.take());
        if state.phase == Phase::Locking {
            state.phase = Phase::Locked;
        }
        Ok(shutdown || state.phase == Phase::Locked)
    }
}

async fn protected(State(gate): State<Arc<Gate>>, request: Request, next: Next) -> Response {
    let Some(mut lease) = gate.admit() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    tokio::select! {
        biased;
        _ = lease.changed() => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        response = next.run(request) => response,
    }
}

#[cfg(test)]
fn router(gate: Arc<Gate>) -> Router {
    runtime_router(gate.clone(), true)
}

fn runtime_router(gate: Arc<Gate>, experimental: bool) -> Router {
    let readiness = gate.clone();
    let common = Router::new()
        .route("/health", get(|| async { StatusCode::NO_CONTENT }))
        .route(
            "/ready",
            get(move || async move {
                if readiness.phase() == Phase::Unlocked {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }),
        );
    if !experimental {
        return common;
    }
    common.merge(
        Router::new()
            .route(
                "/experimental/probe",
                get(|| async { StatusCode::NO_CONTENT }),
            )
            .fallback(|| async { StatusCode::NOT_FOUND })
            .layer(middleware::from_fn_with_state(gate, protected)),
    )
}

fn uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn validate_dir(path: &Path) -> io::Result<std::fs::File> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| io::Error::other("Socket requires an explicit private parent directory"))?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)?;
    let meta = dir.metadata()?;
    if meta.uid() != uid() || meta.mode() & 0o777 != 0o700 {
        return Err(io::Error::other(
            "Socket parent must be owned by the service UID and mode 0700",
        ));
    }
    Ok(dir)
}

fn socket_meta(path: &Path) -> io::Result<fs::Metadata> {
    let meta = path.symlink_metadata()?;
    if meta.uid() != uid() || !meta.file_type().is_socket() || meta.mode() & 0o777 != 0o600 {
        return Err(io::Error::other(
            "Expected a socket owned by the service UID with mode 0600",
        ));
    }
    Ok(meta)
}

struct Socket {
    _dir: std::fs::File,
    listener: UnixListener,
    path: PathBuf,
    inode: (u64, u64),
}

impl Socket {
    fn bind(path: &Path) -> io::Result<Self> {
        let dir = validate_dir(path)?;
        // Serialize startup and stale socket removal for this private directory.
        if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("Socket filename required"))?;
        let anchored = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
        match anchored.symlink_metadata() {
            Ok(meta) => {
                // A crash between bind and chmod can leave a socket with a different mode.
                if meta.uid() != uid() || !meta.file_type().is_socket() {
                    return Err(io::Error::other(
                        "Refusing to replace an unexpected socket path",
                    ));
                }
                match std::os::unix::net::UnixStream::connect(&anchored) {
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        fs::remove_file(&anchored)?
                    }
                    _ => {
                        return Err(io::Error::other(
                            "Socket is in use or its status is unknown",
                        ));
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&anchored)?;
        let meta = anchored.symlink_metadata()?;
        let socket = Self {
            _dir: dir,
            listener,
            path: anchored,
            inode: (meta.dev(), meta.ino()),
        };
        fs::set_permissions(&socket.path, fs::Permissions::from_mode(0o600))?;
        Ok(socket)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Ok(meta) = self.path.symlink_metadata()
            && meta.file_type().is_socket()
            && (meta.dev(), meta.ino()) == self.inode
            && let Err(error) = fs::remove_file(&self.path)
        {
            eprintln!("Control socket cleanup failed: {error}");
        }
    }
}

#[derive(PartialEq, Eq, Debug)]
enum Op {
    Status,
    Unlock,
    Lock,
}

fn check_uid(expected: u32, actual: u32) -> io::Result<()> {
    if actual != expected {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn header(bytes: [u8; 4]) -> io::Result<(Op, usize)> {
    let count = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let op = match (bytes[0], bytes[1], count) {
        (1, 1, 0) => Op::Status,
        (1, 2, 1..=1024) => Op::Unlock,
        (1, 3, 0) => Op::Lock,
        _ => return Err(io::Error::other("Invalid control frame")),
    };
    Ok((op, count))
}

struct Scrub {
    files: Arc<Files>,
    bytes_per_second: u64,
}

impl Scrub {
    fn start(&self, gate: &Arc<Gate>) {
        if self.bytes_per_second == 0 {
            return;
        }
        let (key, cancel) = {
            let mut state = gate.lifecycle.lock().unwrap();
            if state.scrub_started {
                return;
            }
            let Some(key) = state
                .key
                .as_ref()
                .filter(|_| state.phase == Phase::Unlocked)
            else {
                return;
            };
            let key = key.clone();
            state.scrub_started = true;
            (key, state.operations.subscribe())
        };
        let files = self.files.clone();
        let gate = gate.clone();
        let bytes_per_second = self.bytes_per_second;
        tokio::spawn(async move {
            let mut cancel = cancel;
            let busy = move || gate.lifecycle.lock().unwrap().operations.receiver_count() > 1;
            let mut idle_since = Instant::now();
            loop {
                if busy() {
                    idle_since = Instant::now();
                }
                if idle_since.elapsed() >= Duration::from_secs(2) {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = cancel.changed() => {
                        drop(key);
                        return;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
            tokio::task::spawn_blocking(move || {
                let result = files.scrub(&key, |bytes| {
                    let duration = Duration::from_secs_f64(bytes as f64 / bytes_per_second as f64);
                    let mut eligible = Instant::now() + duration;
                    loop {
                        if cancel.has_changed().unwrap_or(true) {
                            return false;
                        }
                        if busy() {
                            eligible = Instant::now() + duration;
                            std::thread::sleep(Duration::from_millis(20));
                            continue;
                        }
                        let delay = eligible.saturating_duration_since(Instant::now());
                        if delay.is_zero() {
                            return true;
                        }
                        std::thread::sleep(delay.min(Duration::from_millis(20)));
                    }
                });
                if let Err(error) = result {
                    if crate::terminal_output::interactive() {
                        crate::terminal_output::status(
                            "FAIL",
                            "Integrity check could not complete",
                        );
                    }
                    eprintln!("RFS2 background scrub interrupted: {error}");
                }
                // Release the key before acknowledging drain via the watch receiver.
                drop(key);
                drop(cancel);
            });
        });
    }
}

async fn control(
    mut stream: UnixStream,
    gate: Arc<Gate>,
    fixture: Arc<Fixture>,
    scrub: Arc<Scrub>,
    mut stopping: watch::Receiver<()>,
) -> io::Result<()> {
    check_uid(uid(), stream.peer_cred()?.uid())?;
    let request = tokio::time::timeout(IO_TIMEOUT, async {
        let mut bytes = [0; 4];
        stream.read_exact(&mut bytes).await?;
        let (op, len) = header(bytes)?;
        let mut password = None;
        if len > 0 {
            let mut page = SecretPage::new(len)
                .inspect_err(|error| eprintln!("Secret page allocation failed: {error}"))?;
            stream.read_exact(&mut page).await?;
            std::str::from_utf8(&page).map_err(|_| io::Error::other("Invalid control encoding"))?;
            password = Some(page);
        }
        // Client half-closes after its sole request. Reject trailing data.
        if stream.read(&mut bytes[..1]).await? != 0 {
            return Err(io::Error::other("Trailing control data"));
        }
        Ok::<_, io::Error>((op, password))
    });
    let (op, password) = tokio::select! {
        biased;
        _ = stopping.changed() => return Ok(()),
        result = request => result??,
    };
    let response = match op {
        Op::Status => match gate.phase() {
            Phase::Locked => "Locked\n",
            Phase::Unlocking => "Unlocking\n",
            Phase::Unlocked => "Unlocked\n",
            Phase::Locking => "Locking\n",
            Phase::Shutdown => "Shutdown\n",
        },
        Op::Lock => {
            if gate.close(false).await? {
                "Locked\n"
            } else {
                "Busy\n"
            }
        }
        Op::Unlock => {
            if !gate.begin_unlock() {
                "Busy\n"
            } else {
                let key = tokio::task::spawn_blocking(move || {
                    let password = password.expect("unlock frame contains a password");
                    match fixture.unlock_key(&password) {
                        Ok(key) => Some(key),
                        Err(error) => {
                            // Never print record contents or the supplied password.
                            eprintln!("Unlock failed: {error}");
                            None
                        }
                    }
                })
                .await
                .unwrap_or_else(|_| {
                    eprintln!("Unlock worker failed");
                    None
                });
                if gate.finish_unlock(key) {
                    scrub.start(&gate);
                    "Unlocked\n"
                } else {
                    "Unlock refused\n"
                }
            }
        }
    };
    tokio::time::timeout(
        Duration::from_secs(2),
        stream.write_all(response.as_bytes()),
    )
    .await?
}

async fn serve(
    data: PathBuf,
    socket: PathBuf,
    http_config: HttpConfig,
    experimental: bool,
    strict: bool,
    scrub_rate: u64,
) -> Result<()> {
    let display = !experimental && crate::terminal_output::interactive();
    if display {
        crate::terminal_output::header();
    }
    secure_memory::configure(strict).inspect_err(|_| {
        if display {
            crate::terminal_output::status("FAIL", "Memory protection could not be configured");
        }
    })?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let initialized = tokio::task::spawn_blocking(move || {
        (|| -> Result<_> {
            let fixture = if experimental {
                Fixture::open(&data)?
            } else {
                Fixture::open_runtime(&data)?
            };
            fixture.check_key_file()?;
            if display {
                crate::terminal_output::status(" OK ", "Storage opened");
            }
            Files::start(fixture, experimental)
        })()
        .map_err(|error| error.to_string())
    })
    .await?;
    let (files, fixture) = match initialized {
        Ok(value) => value,
        Err(error) => {
            if display {
                crate::terminal_output::status("FAIL", "Storage could not be opened");
            }
            return Err(error.into());
        }
    };
    let gate = Arc::new(Gate::new());
    if !experimental && io::stdin().is_terminal() {
        let mut secret = SecretPage::new(1026)?;
        let len = tokio::select! {
            result = crate::tools::password::prompt_into(&mut secret, if display { "\n        Master password: " } else { "Master password: " }, true) => result?,
            _ = term.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
        };
        let installation = fixture.clone();
        let result = tokio::task::spawn_blocking(move || {
            installation
                .unlock_key(&secret[..len])
                .map_err(|error| error.to_string())
        })
        .await?;
        let key = match result {
            Ok(key) => key,
            Err(error) => {
                if display {
                    crate::terminal_output::status("FAIL", "Storage unlock failed");
                }
                return Err(error.into());
            }
        };
        gate.begin_unlock();
        gate.finish_unlock(Some(key));
        if display {
            crate::terminal_output::status(" OK ", "Storage unlocked");
        }
    }
    let socket = Socket::bind(&socket).inspect_err(|_| {
        if display {
            crate::terminal_output::status("FAIL", "Control socket could not be opened");
        }
    })?;
    let tcp = TcpListener::bind(&http_config.address)
        .await
        .inspect_err(|_| {
            if display {
                crate::terminal_output::status("FAIL", "HTTP listener could not be opened");
            }
        })?;
    if http_config.public_origin.is_none() {
        eprintln!("WARNING: PUBLIC_ORIGIN is unset. HTTP transport is not encrypted.");
    }
    let kind = if experimental {
        "experimental HTTP"
    } else {
        "HTTP"
    };
    if display {
        crate::terminal_output::status(" OK ", &format!("HTTP listening on {}", tcp.local_addr()?));
    } else {
        println!("{:?}, {kind} on {}", gate.phase(), tcp.local_addr()?);
    }
    let mut clients = JoinSet::new();
    let (stop_control, _) = watch::channel(());
    let (shutdown, http_stop) = tokio::sync::oneshot::channel();
    let files = Arc::new(files);
    let scrub = Arc::new(Scrub {
        files: files.clone(),
        bytes_per_second: scrub_rate,
    });
    scrub.start(&gate);
    let app = runtime_router(gate.clone(), experimental).merge(files_http::file_routes(
        gate.clone(),
        files,
        experimental,
        http_config.public_origin,
    ));
    let mut http = tokio::spawn(
        axum::serve(
            tcp,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = http_stop.await;
        })
        .into_future(),
    );
    let mut http_finished = false;
    let mut expired_sessions = tokio::time::interval(Duration::from_secs(60));
    expired_sessions.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let outcome: Result<()> = loop {
        tokio::select! {
            biased;
            _ = term.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
            result = &mut http => { http_finished = true; break result.map_err(Box::<dyn Error>::from).and_then(|value| value.map_err(Into::into)); }
            _ = expired_sessions.tick() => gate.sessions.expire(),
            _ = clients.join_next(), if !clients.is_empty() => {}
            accepted = socket.listener.accept(), if clients.len() < 16 => {
                match accepted {
                    Ok((stream, _)) => { clients.spawn(control(stream,gate.clone(),fixture.clone(),scrub.clone(),stop_control.subscribe())); }
                    Err(error) => break Err(error.into()),
                }
            }
        }
    };
    stop_control.send_replace(());
    gate.close(true).await?;
    // Close idle HTTP connections as well as cancelling protected handlers.
    let _ = shutdown.send(());
    if !http_finished
        && tokio::time::timeout(DRAIN_TIMEOUT, &mut http)
            .await
            .is_err()
    {
        http.abort();
        let _ = http.await;
    }
    // Keep waiting for a running KDF (and its zeroization). Aborting the
    // async wrapper would detach the blocking task.
    while clients.join_next().await.is_some() {}
    outcome
}

pub async fn serve_production(args: &[String]) -> Result<()> {
    let (data, http_config, socket) = crate::config::server_args(args)?;
    let socket = socket.unwrap_or_else(|| data.join("control.sock"));
    serve(data, socket, http_config, false, true, 1_048_576).await
}

pub fn handles(command: &str) -> bool {
    matches!(command, "serve-rfs2-fixture" | "status" | "unlock" | "lock")
}

pub async fn run(command: &str, args: &[String]) -> Result<()> {
    const USAGE: &str = "serve-rfs2-fixture --data-dir PATH [--socket PATH] [--http-port N] [--scrub-bytes-per-second N] [--allow-degraded-memory]\nstatus|unlock|lock [--socket PATH] [--allow-degraded-memory for unlock]";
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let mut socket = None;
    let mut data = None;
    let mut port = None;
    let mut scrub_rate = None;
    let mut strict = true;
    let is_server = command == "serve-rfs2-fixture";
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--socket" if socket.is_none() => {
                socket = Some(PathBuf::from(iter.next().ok_or(USAGE)?))
            }
            "--data-dir" if is_server && data.is_none() => {
                data = Some(PathBuf::from(iter.next().ok_or(USAGE)?))
            }
            "--http-port" if is_server && port.is_none() => {
                port = Some(iter.next().ok_or(USAGE)?.parse()?)
            }
            "--scrub-bytes-per-second" if is_server && scrub_rate.is_none() => {
                scrub_rate = Some(iter.next().ok_or(USAGE)?.parse()?);
            }
            "--allow-degraded-memory" if strict && (is_server || command == "unlock") => {
                strict = false
            }
            _ => return Err(USAGE.into()),
        }
    }
    let data = if is_server {
        data.ok_or(USAGE)?
    } else {
        crate::config::recovery_data_dir(&[])?
    };
    let path = socket.unwrap_or_else(|| data.join("control.sock"));
    if is_server {
        return serve(
            data,
            path,
            HttpConfig::new(true, port.unwrap_or(3000), crate::config::public_origin()?),
            true,
            strict,
            scrub_rate.unwrap_or(1_048_576),
        )
        .await;
    }
    client(command, &path, strict).await
}

async fn client(command: &str, path: &Path, strict: bool) -> Result<()> {
    let _dir = validate_dir(path)?;
    socket_meta(path)?;
    let mut stream = UnixStream::connect(path).await?;
    check_uid(uid(), stream.peer_cred()?.uid())?;
    let op = match command {
        "status" => 1,
        "unlock" => 2,
        _ => 3,
    };
    if op == 2 {
        secure_memory::configure(strict)?;
        let mut secret = SecretPage::new(1026)?;
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        let len = tokio::select! {
            result = crate::tools::password::prompt_master_into(&mut secret) => result?,
            _ = term.recv() => return Err("Unlock interrupted".into()),
            _ = interrupt.recv() => return Err("Unlock interrupted".into()),
        };
        let [lo, hi] = (len as u16).to_le_bytes();
        stream.write_all(&[1, op, lo, hi]).await?;
        stream.write_all(&secret[..len]).await?;
    } else {
        stream.write_all(&[1, op, 0, 0]).await?;
    }
    stream.shutdown().await?;
    let mut reply = Vec::new();
    tokio::time::timeout(IO_TIMEOUT, stream.take(33).read_to_end(&mut reply)).await??;
    let message = match reply.as_slice() {
        b"Locked\n" => "Locked",
        b"Unlocking\n" => "Unlocking",
        b"Unlocked\n" => "Unlocked",
        b"Locking\n" => "Locking",
        b"Shutdown\n" => "Shutdown",
        b"Busy\n" => return Err("Control service busy".into()),
        b"Unlock refused\n" => return Err("Unlock refused".into()),
        _ => return Err("Invalid control response".into()),
    };
    if (op == 2 && message != "Unlocked") || (op == 3 && message != "Locked") {
        return Err("Unexpected control state".into());
    }
    println!("{message}");
    Ok(())
}

#[cfg(test)]
mod tests;

mod files_http;
