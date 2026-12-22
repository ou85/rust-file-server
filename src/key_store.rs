use base64::{Engine, engine::general_purpose::STANDARD};
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction,
};
use rust_file_server::rfs2_keys::{
    Keyring, MAX_ENVELOPE, Profile, SecretKey, unwrap_user, wrap_user,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("rfs2_key_state");
const USERS: TableDefinition<&str, &str> = TableDefinition::new("users");
const PRODUCTION_MARKER: &str = "rfs2-production-v1";
const MARKER: &str = "key-management-fixture-v1";
const KEY_FILE: &str = "rfs.key";
const DB_FILE: &str = "metadata.redb";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Boundary {
    KeyCreated,
    KeyWritten,
    KeySynced,
    KeyVerified,
    KeyRenamed,
    KeyDirectorySynced,
    BackupFilesSynced,
    BackupRenamed,
    BackupDirectorySynced,
    BeforeCommit,
    AfterCommit,
}

fn no_fault(_: &'static str, _: Boundary) -> io::Result<()> {
    Ok(())
}
type Fault = dyn Fn(&'static str, Boundary) -> io::Result<()>;

#[derive(Clone, Copy, PartialEq, Eq)]
struct State {
    installation: [u8; 16],
    generation: u64,
    production: bool,
}

impl State {
    fn load(db: &impl ReadableDatabase) -> Result<Self> {
        let tx = db.begin_read()?;
        Self::load_snapshot(&tx)
    }

    fn load_snapshot(tx: &redb::ReadTransaction) -> Result<Self> {
        let table = match tx.open_table(STATE) {
            Err(redb::TableError::TableDoesNotExist(_)) => {
                return Err("Not an RFS2 installation".into());
            }
            result => result?,
        };
        let (row, production) = match (table.get(MARKER)?, table.get(PRODUCTION_MARKER)?) {
            (Some(row), None) => (row, false),
            (None, Some(row)) => (row, true),
            _ => return Err("Missing or conflicting RFS2 installation marker".into()),
        };
        let bytes: &[u8; 24] = row
            .value()
            .try_into()
            .map_err(|_| "Invalid RFS2 installation marker")?;
        let generation = u64::from_le_bytes(bytes[16..].try_into()?);
        if generation == 0 {
            return Err("Invalid active key generation".into());
        }
        Ok(Self {
            installation: bytes[..16].try_into()?,
            generation,
            production,
        })
    }

    fn save(self, tx: &WriteTransaction) -> Result<()> {
        let mut bytes = [0; 24];
        bytes[..16].copy_from_slice(&self.installation);
        bytes[16..].copy_from_slice(&self.generation.to_le_bytes());
        let marker = if self.production {
            PRODUCTION_MARKER
        } else {
            MARKER
        };
        tx.open_table(STATE)?.insert(marker, bytes.as_slice())?;
        Ok(())
    }
}

fn proc_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn private_metadata(file: &File, mode: u32) -> Result<fs::Metadata> {
    let meta = file.metadata()?;
    // geteuid has no input or pointer arguments.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o777 != mode {
        return Err(format!("Expected current-user ownership and mode {mode:04o}").into());
    }
    Ok(meta)
}

fn private_directory(path: &Path) -> Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    private_metadata(&dir, 0o700)?;
    Ok(dir)
}

fn private_file(path: &Path, write: bool) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = private_metadata(&file, 0o600)?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err("Expected a regular private file with one directory entry".into());
    }
    Ok(file)
}

fn create_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

fn new_directory(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    let from = std::ffi::CString::new(from.as_os_str().as_encoded_bytes())?;
    let to = std::ffi::CString::new(to.as_os_str().as_encoded_bytes())?;
    // Both strings remain alive for the duration of this Linux syscall.
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_envelope(file: &File) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take((MAX_ENVELOPE + 1) as u64)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn write_key(
    dir: &File,
    ring: &Keyring,
    password: &[u8],
    replace: bool,
    phase: &'static str,
    fail: &Fault,
) -> Result<()> {
    let bytes = ring.encode(password)?;
    publish_key(dir, &bytes, replace, phase, fail, |stored| {
        if !ring.same_keys(&Keyring::open(stored, password)?) {
            return Err("Staged rfs.key verification failed".into());
        }
        Ok(())
    })
}

fn publish_key(
    dir: &File,
    bytes: &[u8],
    replace: bool,
    phase: &'static str,
    fail: &Fault,
    verify: impl FnOnce(&[u8]) -> Result<()>,
) -> Result<()> {
    let directory = proc_path(dir);
    let temp = directory.join(format!(".rfs.key.{}.tmp", uuid::Uuid::new_v4()));
    let output = directory.join(KEY_FILE);
    let mut file = create_file(&temp)?;
    // On failure the temporary ciphertext remains available for inspection.
    fail(phase, Boundary::KeyCreated)?;
    file.write_all(bytes)?;
    fail(phase, Boundary::KeyWritten)?;
    file.sync_all()?;
    fail(phase, Boundary::KeySynced)?;
    let stored = read_envelope(&private_file(&temp, false)?)?;
    verify(&stored)?;
    fail(phase, Boundary::KeyVerified)?;
    if replace {
        private_file(&output, false)?;
        fs::rename(&temp, &output)?;
    } else {
        rename_new(&temp, &output)?;
    }
    fail(phase, Boundary::KeyRenamed)?;
    dir.sync_all()?;
    fail(phase, Boundary::KeyDirectorySynced)?;
    Ok(())
}

fn user_record(id: &str, json: &str) -> Result<([u8; 16], Value, Vec<u8>)> {
    let uuid = uuid::Uuid::parse_str(id).map_err(|_| "Invalid user ID")?;
    let record: Value = serde_json::from_str(json).map_err(|_| "Invalid user record")?;
    if record["id"].as_str() != Some(id) {
        return Err("User record ID mismatch".into());
    }
    let encoded = record["encrypted_data_key"]
        .as_str()
        .ok_or("Missing user key envelope")?;
    if encoded.len() != 108 {
        return Err("Invalid user key envelope length".into());
    }
    let envelope = STANDARD
        .decode(encoded)
        .map_err(|_| "Invalid user key encoding")?;
    Ok((*uuid.as_bytes(), record, envelope))
}

fn verify_users(db: &impl ReadableDatabase, state: State, ring: &Keyring) -> Result<()> {
    if state.installation != ring.installation {
        return Err("Installation ID mismatch".into());
    }
    ring.key(state.generation)?;
    let tx = db.begin_read()?;
    for row in tx.open_table(USERS)?.iter()? {
        let (id, record) = row?;
        let (owner, _, envelope) = user_record(id.value(), record.value())?;
        unwrap_user(ring, state.generation, &owner, &envelope)?;
    }
    Ok(())
}

pub struct Fixture {
    db: Database,
    database_file: File,
    dir: File,
    _lock: InstallationLock,
}

struct InstallationLock {
    _internal: File,
    registration: Option<[u8; 16]>,
}

impl InstallationLock {
    fn check(&self, state: State) -> Result<()> {
        if self.registration != state.production.then_some(state.installation) {
            return Err("RFS2 installation registration does not match Redb".into());
        }
        Ok(())
    }
}

fn flock(file: &File) -> io::Result<()> {
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn lock_fixture(path: &Path) -> Result<(File, InstallationLock)> {
    lock_directory(path, private_directory(path)?)
}

fn lock_directory(path: &Path, dir: File) -> Result<(File, InstallationLock)> {
    let root = proc_path(&dir);
    let internal = private_file(&root.join(".key-management.lock"), true)?;
    flock(&internal)?;
    let registration = initialization::registered_installation(path, &dir)?;
    Ok((
        dir,
        InstallationLock {
            _internal: internal,
            registration,
        },
    ))
}

impl Fixture {
    pub fn open_runtime(path: &Path) -> Result<Self> {
        let dir = private_directory(path)?;
        let root = proc_path(&dir);
        for name in ["blobs", "tmp"] {
            match root.join(name).symlink_metadata() {
                Ok(_) => return Err("Legacy RFS1 storage is incompatible with RFS2 startup".into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let (dir, lock) = lock_directory(path, dir)?;
        let root = proc_path(&dir);
        // Require the existing RFS2 layout before Redb can repair its database.
        private_directory(&root.join(files::BLOBS_DIR))?;
        private_directory(&root.join(files::PARTIAL_DIR))?;
        let key = private_file(&root.join(KEY_FILE), false)?;
        let (_, installation, generations) = Keyring::inspect(&read_envelope(&key)?)?;
        let database_file = private_file(&root.join(DB_FILE), true)?;
        let db_path = proc_path(&database_file);
        // Check clean databases before a writable Redb open. A dirty RFS2
        // database can require Redb recovery under the installation lock.
        match redb::ReadOnlyDatabase::open(&db_path) {
            Ok(db) => {
                let state = State::load(&db)?;
                lock.check(state)?;
                if state.installation != installation || !generations.contains(&state.generation) {
                    return Err(
                        "rfs.key does not match the active installation and generation".into(),
                    );
                }
            }
            Err(redb::DatabaseError::RepairAborted) => {}
            Err(error) => return Err(error.into()),
        }
        let db = Database::open(&db_path)?;
        lock.check(State::load(&db)?)?;
        Ok(Self {
            db,
            database_file,
            dir,
            _lock: lock,
        })
    }

    pub fn open(path: &Path) -> Result<Self> {
        let (dir, lock) = lock_fixture(path)?;
        let database_file = private_file(&proc_path(&dir).join(DB_FILE), true)?;
        let db = Database::open(proc_path(&database_file))?;
        lock.check(State::load(&db)?)?;
        Ok(Self {
            db,
            database_file,
            dir,
            _lock: lock,
        })
    }

    pub fn accounts(&self) -> crate::metadata::MetadataStore<'_> {
        crate::metadata::MetadataStore::new(&self.db)
    }

    fn load(&self, password: &[u8]) -> Result<(State, Keyring)> {
        let state = State::load(&self.db)?;
        let ring = Keyring::open(&self.key_bytes()?, password)?;
        verify_users(&self.db, state, &ring)?;
        Ok((state, ring))
    }

    fn key_bytes(&self) -> Result<Vec<u8>> {
        read_envelope(&private_file(&proc_path(&self.dir).join(KEY_FILE), false)?)
    }

    pub fn unlock_key(&self, password: &[u8]) -> Result<SecretKey> {
        self.load(password)?.1.into_single_key().map_err(Into::into)
    }

    pub fn check_key_file(&self) -> Result<()> {
        let state = State::load(&self.db)?;
        let (_, installation, generations) = Keyring::inspect(&self.key_bytes()?)?;
        if installation != state.installation || !generations.contains(&state.generation) {
            return Err("rfs.key does not match the active installation and generation".into());
        }
        Ok(())
    }

    pub fn verify(&self, password: &[u8]) -> Result<u64> {
        Ok(self.load(password)?.0.generation)
    }

    pub fn change_password(&self, old: &[u8], new: &[u8], profile: Option<Profile>) -> Result<()> {
        let (_, mut ring) = self.load(old)?;
        if ring.generations().count() != 1 {
            return Err("Resume key rotation before changing the master password".into());
        }
        ring.profile = profile.unwrap_or(ring.profile);
        write_key(&self.dir, &ring, new, true, "password", &no_fault)
    }

    pub fn rotate(&self, password: &[u8], backup: &Path, resume: bool) -> Result<u64> {
        self.rotate_with(password, backup, resume, &no_fault)
    }

    fn rotate_with(
        &self,
        password: &[u8],
        backup: &Path,
        resume: bool,
        fail: &Fault,
    ) -> Result<u64> {
        let (mut state, mut ring) = self.load(password)?;
        let generations: Vec<_> = ring.generations().collect();
        let target = match generations.as_slice() {
            [_] if resume => {
                // A crash after rename but before fsync may leave a valid single envelope.
                self.dir.sync_all()?;
                return Ok(state.generation);
            }
            [_] => {
                self.backup(password, backup, state, &self.key_bytes()?, "before", fail)?;
                let next = ring.add_generation()?;
                write_key(&self.dir, &ring, password, true, "dual", fail)?;
                next
            }
            [_, new] if resume => {
                // Ensure the canonical dual envelope survives power loss before changing Redb.
                self.dir.sync_all()?;
                *new
            }
            _ => return Err("Rotation pending. Run with --resume".into()),
        };
        if state.generation != target {
            self.switch_generation(&ring, state, target, fail)?;
            state = State::load(&self.db)?;
        }
        if state.generation != target {
            return Err("Redb generation did not switch".into());
        }
        verify_users(&self.db, state, &ring)?;
        // Prune the in-memory ring first. Keep the canonical envelope intact
        // until the verified backup and its directory entry are durable.
        ring.retain_generation(target)?;
        let envelope = ring.encode(password)?;
        self.backup(password, backup, state, &envelope, "after", fail)?;
        write_key(&self.dir, &ring, password, true, "prune", fail)?;
        Ok(target)
    }

    fn switch_generation(
        &self,
        ring: &Keyring,
        state: State,
        target: u64,
        fail: &Fault,
    ) -> Result<()> {
        let read = self.db.begin_read()?;
        let old_users = read.open_table(USERS)?;
        let mut tx = self.db.begin_write()?;
        tx.set_durability(Durability::Immediate)?;
        {
            let mut users = tx.open_table(USERS)?;
            for row in old_users.iter()? {
                let (id, value) = row?;
                let (owner, mut record, envelope) = user_record(id.value(), value.value())?;
                let key = unwrap_user(ring, state.generation, &owner, &envelope)?;
                record["encrypted_data_key"] = STANDARD
                    .encode(wrap_user(ring, target, &owner, &key)?)
                    .into();
                users.insert(id.value(), serde_json::to_string(&record)?.as_str())?;
            }
        }
        State {
            generation: target,
            ..state
        }
        .save(&tx)?;
        fail("redb", Boundary::BeforeCommit)?;
        tx.commit()?;
        fail("redb", Boundary::AfterCommit)?;
        Ok(())
    }

    fn backup(
        &self,
        password: &[u8],
        root: &Path,
        state: State,
        envelope: &[u8],
        phase: &'static str,
        fail: &Fault,
    ) -> Result<()> {
        let root = private_directory(root)?;
        // These paths are resolved from pinned handles, not the original arguments.
        let root_path = proc_path(&root);
        if fs::canonicalize(&root_path)?.starts_with(fs::canonicalize(proc_path(&self.dir))?) {
            return Err("Backup directory must be outside the fixture".into());
        }
        let id = uuid::Uuid::new_v4();
        let temp = root_path.join(format!(".pending-{id}"));
        let final_path = root_path.join(format!("generation-{}-{id}", state.generation));
        new_directory(&temp)?;
        let dir = private_directory(&temp)?;
        let key_path = temp.join(KEY_FILE);
        sync_bytes(&key_path, envelope)?;
        let stored = read_envelope(&private_file(&key_path, false)?)?;
        if stored != envelope {
            return Err("Backup rfs.key does not match the staged envelope".into());
        }
        // Source Redb remains exclusively open with no concurrent writer while copying.
        let mut copied = create_file(&temp.join(DB_FILE))?;
        let mut source = File::open(proc_path(&self.database_file))?;
        io::copy(&mut source, &mut copied)?;
        copied.sync_all()?;
        let copy = Database::open(temp.join(DB_FILE))?;
        let backup_state = State::load(&copy)?;
        if backup_state != state {
            return Err("Backup generation or installation mismatch".into());
        }
        let ring = Keyring::open(&stored, password)?;
        if ring.generations().ne(std::iter::once(state.generation)) {
            return Err("Backup rfs.key must contain only the active generation".into());
        }
        verify_users(&copy, backup_state, &ring)?;
        drop(copy);
        copied.sync_all()?;
        let manifest = serde_json::json!({
            "format": 1,
            "installation_id": hex::encode(state.installation),
            "active_generation": state.generation,
            "rfs.key_sha256": hex::encode(Sha256::digest(&stored)),
            "metadata.redb_sha256": sha256_file(&temp.join(DB_FILE))?,
        });
        sync_bytes(
            &temp.join("manifest.json"),
            &serde_json::to_vec_pretty(&manifest)?,
        )?;
        dir.sync_all()?;
        fail(phase, Boundary::BackupFilesSynced)?;
        rename_new(&temp, &final_path)?;
        fail(phase, Boundary::BackupRenamed)?;
        root.sync_all()?;
        fail(phase, Boundary::BackupDirectorySynced)?;
        Ok(())
    }
}

fn sync_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = create_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = private_file(path, false)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 16384];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hex::encode(hash.finalize()))
}

pub fn init_fixture(
    path: &Path,
    password: &[u8],
    profile: Profile,
    login_hash: Option<&str>,
) -> Result<()> {
    let parent_path = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent_path)?;
    let name = path
        .file_name()
        .ok_or("Expected a new fixture directory path")?;
    let root = proc_path(&parent);
    let output = root.join(name);
    match output.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(_) => return Err("Fixture destination already exists".into()),
    }
    let staging = root.join(format!(".rfs035-fixture-{}", uuid::Uuid::new_v4()));
    new_directory(&staging)?;
    let dir = private_directory(&staging)?;
    let ring = Keyring::fresh(profile)?;
    write_key(&dir, &ring, password, false, "init", &no_fault)?;
    let db_file = create_file(&staging.join(DB_FILE))?;
    let db = Database::create(proc_path(&db_file))?;
    let mut tx = db.begin_write()?;
    tx.set_durability(Durability::Immediate)?;
    State {
        installation: ring.installation,
        generation: 1,
        production: false,
    }
    .save(&tx)?;
    {
        let mut users = tx.open_table(USERS)?;
        for name in ["synthetic-active", "synthetic-inactive"] {
            let id = uuid::Uuid::new_v4();
            let wrapped = wrap_user(&ring, 1, id.as_bytes(), &SecretKey::generate()?)?;
            let user = serde_json::json!({
                "id": id.to_string(), "username": name, "active": name == "synthetic-active",
                "deletion_pending": name == "synthetic-inactive",
                "role": "user", "auth_version": 1, "password_change_required": name != "synthetic-active" || login_hash.is_none(),
                "password_hash": if name == "synthetic-active" { login_hash.unwrap_or("") } else { "" },
                "encrypted_data_key": STANDARD.encode(wrapped),
            });
            users.insert(id.to_string().as_str(), user.to_string().as_str())?;
        }
    }
    tx.commit()?;
    verify_users(&db, State::load(&db)?, &ring)?;
    drop(db);
    db_file.sync_all()?;
    create_file(&staging.join(".key-management.lock"))?.sync_all()?;
    dir.sync_all()?;
    rename_new(&staging, &output)?;
    parent.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests;

pub mod files;
pub mod initialization;
