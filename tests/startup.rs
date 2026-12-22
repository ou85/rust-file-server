#![cfg(target_os = "linux")]

use std::{
    fs::{self, DirBuilder, File},
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{DirBuilderExt, FileTypeExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(90);
const MASTER: &str = "synthetic master password";
const ADMIN: &str = "synthetic administrator password";

struct Installation(PathBuf);

impl Drop for Installation {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Process(Child);

impl Process {
    fn wait(&mut self) -> std::process::ExitStatus {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "server process did not exit");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Output {
    chunks: Receiver<Vec<u8>>,
    pending: Vec<u8>,
}

impl Output {
    fn new(mut reader: impl Read + Send + 'static) -> Self {
        let (sender, chunks) = mpsc::channel();
        thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok(count) = reader.read(&mut buffer) {
                if count == 0 || sender.send(buffer[..count].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self {
            chunks,
            pending: Vec::new(),
        }
    }

    fn through(&mut self, marker: &str) -> String {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(start) = self
                .pending
                .windows(marker.len())
                .position(|bytes| bytes == marker.as_bytes())
            {
                let output: Vec<_> = self.pending.drain(..start + marker.len()).collect();
                return String::from_utf8_lossy(&output).into_owned();
            }
            let chunk = self
                .chunks
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|error| {
                    panic!(
                        "waiting for {marker:?}: {error}; output: {}",
                        String::from_utf8_lossy(&self.pending)
                    )
                });
            self.pending.extend(chunk);
        }
    }

    fn port_suffix(&mut self) -> u16 {
        let port = self.through("\n").trim().parse().unwrap();
        assert_ne!(port, 3000, "PORT=0 should select an ephemeral port");
        port
    }
}

struct Terminal {
    process: Process,
    input: File,
    output: Output,
}

impl Terminal {
    fn spawn(mut command: Command) -> Self {
        let (mut master, mut slave) = (-1, -1);
        // openpty initializes both descriptors on success. Each is owned by
        // exactly one File and the slave becomes the child's standard streams.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0,
            "openpty: {}",
            io::Error::last_os_error()
        );
        let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        // Prevent the child from retaining the PTY master after exec.
        assert_ne!(
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) },
            -1
        );
        command
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave);
        // The application opens /dev/tty for hidden input. Give it a new
        // session and make its already-connected stdin the controlling TTY.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 || libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0) == -1
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let process = Process(command.spawn().unwrap());
        drop(command);
        let output = Output::new(master.try_clone().unwrap());
        Self {
            process,
            input: master,
            output,
        }
    }

    fn reply(&mut self, prompt: &str, value: &str) {
        self.output.through(prompt);
        writeln!(self.input, "{value}").unwrap();
    }
}

fn command(executable: &Path) -> Command {
    let mut command = Command::new(executable);
    command
        .current_dir(std::env::temp_dir())
        .env_remove("PORT")
        .env_remove("PUBLIC_ORIGIN")
        .env_remove("RFS_DATA_DIR");
    command
}

fn readiness(port: u16, expected: u16) {
    let mut stream =
        TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), Duration::from_secs(5))
            .unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(b"GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(
        response.starts_with(&format!("HTTP/1.1 {expected} ")),
        "{response}"
    );
}

fn assert_layout(app: &Path) {
    let mut names: Vec<_> = fs::read_dir(app)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, [".env", "data", "filesrv"]);
}

#[test]
fn terminal_and_service_startup_use_application_directory() {
    let app =
        Installation(std::env::temp_dir().join(format!("rfs-startup-{}", uuid::Uuid::new_v4())));
    DirBuilder::new().mode(0o700).create(&app.0).unwrap();
    let executable = app.0.join("filesrv");
    fs::copy(env!("CARGO_BIN_EXE_rust-file-server"), &executable).unwrap();
    fs::write(app.0.join(".env"), "PORT=0\n").unwrap();

    let mut init = command(&executable);
    init.arg("init");
    {
        let mut terminal = Terminal::spawn(init);
        terminal.reply("New master password: ", MASTER);
        terminal.reply("Repeat new master password: ", MASTER);
        terminal.reply("Administrator username: ", "operator");
        terminal.reply("New administrator password: ", ADMIN);
        terminal.reply("Repeat new administrator password: ", ADMIN);
        terminal.output.through("RFS2 initialization complete");
        assert!(terminal.process.wait().success());
    }
    assert_layout(&app.0);

    let socket = app.0.join("data/control.sock");
    {
        let mut terminal = Terminal::spawn(command(&executable));
        let startup = terminal.output.through("Master password: ");
        assert!(startup.contains("RUST FILE SERVER"));
        assert!(startup.contains("\x1b[32m[ OK ]\x1b[0m Storage opened"));
        assert!(startup.contains("0 files found, no structural errors"));
        writeln!(terminal.input, "{MASTER}").unwrap();
        let output = terminal.output.through("HTTP listening on 0.0.0.0:");
        assert!(output.contains("\x1b[32m[ OK ]\x1b[0m Storage unlocked"));
        assert!(output.contains("HTTP transport is not encrypted"));
        assert!(!output.contains(MASTER), "master password was echoed");
        let port = terminal.output.port_suffix();
        readiness(port, 204);
        let integrity = terminal
            .output
            .through("Integrity check: 0 files, 0 blocks verified");
        assert!(integrity.contains("\x1b[32m[ OK ]\x1b[0m"));
        assert!(
            fs::symlink_metadata(&socket)
                .unwrap()
                .file_type()
                .is_socket()
        );
        terminal.process.0.kill().unwrap();
        terminal.process.wait();
    }
    assert!(socket.exists(), "SIGKILL should leave a stale socket");

    fs::write(
        app.0.join(".env"),
        "PORT=0\nPUBLIC_ORIGIN=https://files.example:8443\n",
    )
    .unwrap();
    let mut server = Process(
        command(&executable)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = Output::new(server.0.stdout.take().unwrap());
    output.through("Locked, HTTP on 127.0.0.1:");
    let port = output.port_suffix();
    readiness(port, 503);
    let mut unlock = command(&executable);
    unlock.arg("unlock");
    {
        let mut terminal = Terminal::spawn(unlock);
        terminal.reply("Master password: ", MASTER);
        terminal.output.through("Unlocked");
        assert!(terminal.process.wait().success());
    }
    readiness(port, 204);
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let login = format!(r#"{{"username":"operator","password":"{ADMIN}"}}"#);
    write!(
        stream,
        "POST /login HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: https://files.example:8443\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{login}",
        login.len()
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 204 "), "{response}");
    assert!(
        response
            .lines()
            .any(|line| line.starts_with("set-cookie:") && line.contains("; Secure"))
    );
    assert!(command(&executable).arg("lock").status().unwrap().success());
    readiness(port, 503);
    // The child is still ours and has not been reaped, so the PID cannot be reused.
    assert_eq!(
        unsafe { libc::kill(server.0.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    assert!(server.wait().success());
    assert!(!socket.exists());
    assert_layout(&app.0);
}

#[test]
fn offline_master_password_restores_terminal_echo() {
    fn echo(terminal: &Terminal) -> bool {
        let mut settings = std::mem::MaybeUninit::<libc::termios>::uninit();
        assert_eq!(
            unsafe { libc::tcgetattr(terminal.input.as_raw_fd(), settings.as_mut_ptr()) },
            0
        );
        unsafe { settings.assume_init() }.c_lflag & libc::ECHO != 0
    }

    let executable = Path::new(env!("CARGO_BIN_EXE_rust-file-server"));
    let fixture =
        Installation(std::env::temp_dir().join(format!("rfs-password-{}", uuid::Uuid::new_v4())));
    let mut init = command(executable);
    init.args(["key-fixture-init", "--profile", "standard", "--data-dir"])
        .arg(&fixture.0);
    let mut terminal = Terminal::spawn(init);
    terminal.reply("New master password: ", MASTER);
    terminal.reply("Repeat new master password: ", MASTER);
    assert!(terminal.process.wait().success());
    assert!(echo(&terminal));

    for signal in [Some(libc::SIGINT), Some(libc::SIGTERM), None] {
        let mut verify = command(executable);
        verify
            .args(["verify-master-password", "--data-dir"])
            .arg(&fixture.0);
        let mut terminal = Terminal::spawn(verify);
        terminal.output.through("Current master password: ");
        assert!(!echo(&terminal));
        if let Some(signal) = signal {
            assert_eq!(
                unsafe { libc::kill(terminal.process.0.id() as i32, signal) },
                0
            );
            terminal.output.through("Key command interrupted");
        } else {
            terminal.input.write_all(b"\xff\n").unwrap();
            terminal
                .output
                .through("Expected 1–1024 bytes of UTF-8 input");
        }
        assert!(!terminal.process.wait().success());
        assert!(echo(&terminal));
    }

    let mut verify = command(executable);
    verify
        .args(["verify-master-password", "--data-dir"])
        .arg(&fixture.0);
    let mut terminal = Terminal::spawn(verify);
    terminal.output.through("Current master password: ");
    // The terminal's literal-next character preserves CR as data.
    writeln!(terminal.input, "{MASTER}\x16\r\x16\r").unwrap();
    assert!(terminal.process.wait().success());
    terminal.output.through("Verified generation 1");
    assert!(echo(&terminal));
}

#[test]
fn full_backup_and_post_rotation_restore_preserve_files_and_detect_damage() {
    use rust_file_server::rfs2_file::BLOCK;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    fn http(
        port: u16,
        method: &str,
        route: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String, Vec<u8>) {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        write!(stream, "{method} {route} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Length: {}\r\n", body.len()).unwrap();
        for (name, value) in headers {
            write!(stream, "{name}: {value}\r\n").unwrap();
        }
        stream.write_all(b"\r\n").unwrap();
        stream.write_all(body).unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        let split = response
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .unwrap();
        let header = std::str::from_utf8(&response[..split]).unwrap().to_owned();
        let status = header.split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, header, response.split_off(split + 4))
    }

    struct Login {
        cookie: String,
        csrf: String,
    }
    impl Login {
        fn from_headers(header: &str) -> Self {
            let get = |name: &str| {
                header
                    .lines()
                    .find_map(|line| line.strip_prefix(name))
                    .unwrap()
                    .trim()
            };
            Self {
                cookie: get("set-cookie:").split(';').next().unwrap().to_owned(),
                csrf: get("x-csrf-token:").to_owned(),
            }
        }

        fn headers(&self) -> [(&str, &str); 2] {
            [("Cookie", &self.cookie), ("X-CSRF-Token", &self.csrf)]
        }
    }

    fn login(port: u16, username: &str, password: &str) -> Login {
        let input = json!({"username": username, "password": password});
        let (status, header, _) = http(
            port,
            "POST",
            "/login",
            &[("Content-Type", "application/json")],
            input.to_string().as_bytes(),
        );
        assert_eq!(status, 204, "{username}");
        Login::from_headers(&header)
    }

    fn start(executable: &Path, data: &Path) -> (Terminal, u16) {
        let mut cmd = command(executable);
        cmd.env("PORT", "0")
            .arg("--local")
            .arg("--data-dir")
            .arg(data);
        let mut terminal = Terminal::spawn(cmd);
        terminal.reply("Master password: ", MASTER);
        terminal.output.through("HTTP listening on 127.0.0.1:");
        let port = terminal.output.port_suffix();
        readiness(port, 204);
        (terminal, port)
    }

    fn stop(mut terminal: Terminal) {
        assert_eq!(
            unsafe { libc::kill(terminal.process.0.id() as libc::pid_t, libc::SIGTERM) },
            0
        );
        assert!(terminal.process.wait().success());
    }

    fn verify(executable: &Path, data: &Path, status: i32) {
        let mut cmd = command(executable);
        cmd.args(["verify", "--full", "--data-dir"]).arg(data);
        let mut terminal = Terminal::spawn(cmd);
        terminal.reply("Master password: ", MASTER);
        assert_eq!(terminal.process.wait().code(), Some(status), "{data:?}");
        terminal.output.through("RFS2 full verification:");
    }

    // Copy an already stopped installation and, optionally, a verified key pair
    // from the rotation command. This helper is only for this synthetic exercise.
    fn copy_installation(source: &Path, pair: &Path, target: &Path) {
        DirBuilder::new().mode(0o700).create(target).unwrap();
        for file in [".key-management.lock", ".rfs2-installation"] {
            fs::copy(source.join(file), target.join(file)).unwrap();
        }
        for file in ["rfs.key", "metadata.redb"] {
            fs::copy(pair.join(file), target.join(file)).unwrap();
        }
        for directory in ["rfs2-blobs", "rfs2-partial"] {
            DirBuilder::new()
                .mode(0o700)
                .create(target.join(directory))
                .unwrap();
            for file in fs::read_dir(source.join(directory)).unwrap() {
                let file = file.unwrap();
                assert!(file.file_type().unwrap().is_file());
                fs::copy(file.path(), target.join(directory).join(file.file_name())).unwrap();
            }
        }
    }

    fn folder(port: u16, session: &Login, route: &str, name: &str) -> Value {
        let (status, _, body) = http(port, "GET", route, &session.headers(), &[]);
        assert_eq!(status, 200);
        let json: Value = serde_json::from_slice(&body).unwrap();
        let children = json["folders"].as_array().unwrap();
        assert_eq!(children.len(), 1, "{route}");
        assert_eq!(children[0]["name"], name);
        children[0].clone()
    }

    let root = Installation(
        std::env::temp_dir().join(format!("rfs-backup-restore-{}", uuid::Uuid::new_v4())),
    );
    DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let executable = root.0.join("filesrv");
    fs::copy(env!("CARGO_BIN_EXE_rust-file-server"), &executable).unwrap();
    let source = root.0.join("data");
    let mut init = command(&executable);
    init.args(["init", "--data-dir"]).arg(&source);
    let mut terminal = Terminal::spawn(init);
    terminal.reply("New master password: ", MASTER);
    terminal.reply("Repeat new master password: ", MASTER);
    terminal.reply("Administrator username: ", "operator");
    terminal.reply("New administrator password: ", ADMIN);
    terminal.reply("Repeat new administrator password: ", ADMIN);
    assert!(terminal.process.wait().success());

    // Keep the repeated synthetic restores within the integration test budget.
    let mut profile = command(&executable);
    profile
        .args([
            "change-master-password",
            "--profile",
            "standard",
            "--data-dir",
        ])
        .arg(&source);
    let mut terminal = Terminal::spawn(profile);
    terminal.reply("Current master password: ", MASTER);
    terminal.reply("New master password: ", MASTER);
    terminal.reply("Repeat new master password: ", MASTER);
    assert!(terminal.process.wait().success());

    let (server, port) = start(&executable, &source);
    let admin = login(port, "operator", ADMIN);
    let password = "synthetic restored user password";
    let mut expected = Vec::new();
    for (username, fill) in [("reader-one", 0x31), ("reader-two", 0x72)] {
        let [cookie, csrf] = admin.headers();
        let input = json!({"username": username, "password": "temporary password", "role": "user"})
            .to_string();
        assert_eq!(
            http(
                port,
                "POST",
                "/admin/users",
                &[cookie, csrf, ("Content-Type", "application/json")],
                input.as_bytes()
            )
            .0,
            204
        );
        let session = login(port, username, "temporary password");
        let [cookie, csrf] = session.headers();
        let input = json!({"password": password, "confirmation": password}).to_string();
        let (status, header, _) = http(
            port,
            "POST",
            "/change-password",
            &[cookie, csrf, ("Content-Type", "application/json")],
            input.as_bytes(),
        );
        assert_eq!(status, 204);
        let session = Login::from_headers(&header);
        let mut files = Vec::new();
        for (filename, content) in [
            ("empty.txt", Vec::new()),
            ("large.bin", vec![fill; BLOCK + 137]),
        ] {
            let [cookie, csrf] = session.headers();
            let mut body = format!("--rfs-backup\r\nContent-Disposition: form-data; name=\"files\"; filename=\"{filename}\"\r\n\r\n").into_bytes();
            body.extend_from_slice(&content);
            body.extend_from_slice(b"\r\n--rfs-backup--\r\n");
            let route = format!("/files/upload?relative_path=outer%2Finner%2F{filename}");
            let (status, _, output) = http(
                port,
                "POST",
                &route,
                &[
                    cookie,
                    csrf,
                    ("X-Upload-Id", filename),
                    ("Content-Type", "multipart/form-data; boundary=rfs-backup"),
                ],
                &body,
            );
            assert_eq!(status, 201, "{username}/{filename}");
            let uploaded: Value = serde_json::from_slice(&output).unwrap();
            files.push((
                filename,
                uploaded["id"].as_str().unwrap().to_owned(),
                content.len(),
                Sha256::digest(&content),
            ));
        }
        expected.push((username, files));
    }
    stop(server);

    let check_restore = |data: &Path| {
        verify(&executable, data, 0);
        let (server, port) = start(&executable, data);
        let admin = login(port, "operator", ADMIN);
        assert_eq!(
            http(port, "GET", "/admin/users", &admin.headers(), &[]).0,
            200
        );
        for (username, files) in &expected {
            let session = login(port, username, password);
            let outer = folder(port, &session, "/folders", "outer");
            let outer_id = outer["id"].as_str().unwrap();
            let inner = folder(
                port,
                &session,
                &format!("/folders?parent_id={outer_id}"),
                "inner",
            );
            assert_eq!(inner["parent_id"], outer_id);
            let inner_id = inner["id"].as_str().unwrap();
            let (status, _, listing) = http(
                port,
                "GET",
                &format!("/files?folder_id={inner_id}"),
                &session.headers(),
                &[],
            );
            assert_eq!(status, 200);
            let listing: Value = serde_json::from_slice(&listing).unwrap();
            let entries = listing["files"].as_array().unwrap();
            assert_eq!(entries.len(), files.len());
            for (filename, id, size, hash) in files {
                assert!(entries.iter().any(|entry| entry["filename"] == *filename
                    && entry["id"] == *id
                    && entry["size"] == *size));
                let (status, _, bytes) = http(
                    port,
                    "GET",
                    &format!("/files/{id}/download"),
                    &session.headers(),
                    &[],
                );
                assert_eq!(status, 200);
                assert_eq!(bytes.len(), *size);
                assert_eq!(&Sha256::digest(&bytes), hash, "{username}/{filename}");
            }
        }
        stop(server);
    };

    let backup = root.0.join("offline-backup");
    copy_installation(&source, &source, &backup);
    let before = root.0.join("restored-before");
    DirBuilder::new().mode(0o700).create(&before).unwrap();
    let before = before.join("data");
    copy_installation(&backup, &backup, &before);
    check_restore(&before);

    let rotations = root.0.join("rotation-pairs");
    DirBuilder::new().mode(0o700).create(&rotations).unwrap();
    let mut rotate = command(&executable);
    rotate
        .args(["rotate-rfs-key", "--data-dir"])
        .arg(&source)
        .arg("--backup-dir")
        .arg(&rotations);
    let mut terminal = Terminal::spawn(rotate);
    terminal.reply("Current master password: ", MASTER);
    terminal.output.through("Active generation 2");
    assert!(terminal.process.wait().success());
    let pair = fs::read_dir(&rotations)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("generation-2-")
        })
        .unwrap();
    let manifest: Value =
        serde_json::from_slice(&fs::read(pair.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["active_generation"], 2);
    for filename in ["rfs.key", "metadata.redb"] {
        assert_eq!(
            manifest[format!("{filename}_sha256")],
            hex::encode(Sha256::digest(fs::read(pair.join(filename)).unwrap()))
        );
    }
    let after = root.0.join("restored-after");
    DirBuilder::new().mode(0o700).create(&after).unwrap();
    let after = after.join("data");
    copy_installation(&source, &pair, &after);
    check_restore(&after);

    let blobs = after.join("rfs2-blobs");
    let large = fs::read_dir(blobs)
        .unwrap()
        .map(|entry| entry.unwrap())
        .find(|entry| entry.metadata().unwrap().len() > BLOCK as u64)
        .unwrap()
        .path();
    let pristine = fs::read(&large).unwrap();
    fs::remove_file(&large).unwrap();
    verify(&executable, &after, 1);
    let mut damaged = pristine.clone();
    damaged[96] ^= 1;
    fs::write(&large, &damaged).unwrap();
    fs::set_permissions(&large, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    verify(&executable, &after, 1);
    assert_eq!(fs::read(&large).unwrap(), damaged);
    fs::write(&large, pristine).unwrap();
    verify(&executable, &after, 0);
}
