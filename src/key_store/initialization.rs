use super::*;
use crate::domain::{UserAccount, UserRole};
use redb::ReadableTableMetadata;
use std::{ffi::OsString, path::Component};
use uuid::Uuid;

const REGISTRATION: &str = ".rfs2-installation";

struct Destination {
    parent: File,
    name: OsString,
    lock: PathBuf,
    stage: PathBuf,
}

impl Destination {
    fn open(path: &Path) -> Result<Self> {
        let name = path
            .file_name()
            .ok_or("Expected an installation directory name")?;
        if name.as_encoded_bytes().starts_with(b".rfs2-init-") {
            return Err("Installation name uses a reserved staging prefix".into());
        }
        let open = |path: &Path| {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(path)
        };
        let mut parent = open(Path::new(if path.is_absolute() { "/" } else { "." }))?;
        for component in path.parent().unwrap_or_else(|| Path::new("")).components() {
            match component {
                Component::Normal(name) => parent = open(&proc_path(&parent).join(name))?,
                Component::ParentDir => return Err("Use an installation path without '..'".into()),
                _ => {}
            }
        }
        let metadata = parent.metadata()?;
        if (metadata.uid() != unsafe { libc::geteuid() } && metadata.uid() != 0)
            || (metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0)
        {
            return Err(
                "Installation parent must be trusted and protect its directory entries".into(),
            );
        }
        let identifier = hex::encode(Sha256::digest(name.as_encoded_bytes()));
        let root = proc_path(&parent);
        Ok(Self {
            parent,
            name: name.to_owned(),
            lock: root.join(format!(".rfs2-init-{identifier}.lock")),
            stage: root.join(format!(".rfs2-init-{identifier}.stage")),
        })
    }

    fn output(&self) -> PathBuf {
        proc_path(&self.parent).join(&self.name)
    }

    fn require_absent(&self) -> Result<()> {
        require_absent(&self.output(), "Installation destination already exists")
    }
}

fn require_absent(path: &Path, exists: &'static str) -> Result<()> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
        Ok(_) => Err(exists.into()),
    }
}

fn registered_identity(dir: &File, name: &std::ffi::OsStr) -> Result<[u8; 16]> {
    let mut file = private_file(&proc_path(dir).join(REGISTRATION), false)?;
    let mut identity = [0; 16];
    file.read_exact(&mut identity)?;
    let mut stored = Vec::new();
    file.take(256).read_to_end(&mut stored)?;
    if stored != name.as_encoded_bytes() {
        return Err("RFS2 installation is registered for a different directory name".into());
    }
    Ok(identity)
}

pub(super) fn lock_registered(path: &Path, dir: &File) -> Result<Option<(File, [u8; 16])>> {
    match proc_path(dir).join(REGISTRATION).symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let destination = Destination::open(path)?;
    let lock = private_file(&destination.lock, true)?;
    flock(&lock)?;
    let installed = private_directory(&destination.output())?.metadata()?;
    let opened = dir.metadata()?;
    if (installed.dev(), installed.ino()) != (opened.dev(), opened.ino()) {
        return Err("RFS2 installation path changed while opening".into());
    }
    Ok(Some((lock, registered_identity(dir, &destination.name)?)))
}

pub struct Initializer {
    destination: Destination,
    _lock: File,
    resume: bool,
}

impl Initializer {
    pub fn open(path: &Path, resume: bool) -> Result<Self> {
        let destination = Destination::open(path)?;
        destination.require_absent()?;
        let lock = if !resume {
            match create_file(&destination.lock) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    private_file(&destination.lock, true)?
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            private_file(&destination.lock, true)?
        };
        private_metadata(&lock, 0o600)?;
        flock(&lock)?;
        destination.require_absent()?;
        if resume {
            private_directory(&destination.stage)?;
        } else {
            require_absent(
                &destination.stage,
                "Staged installation exists. Use init --resume or move the incomplete staging directory aside before retrying",
            )?;
        }
        lock.sync_all()?;
        destination.parent.sync_all()?;
        Ok(Self {
            destination,
            _lock: lock,
            resume,
        })
    }

    pub fn initialize(self, password: &[u8], username: &str, hash: String) -> Result<()> {
        self.initialize_with(password, username, hash, |_| Ok(()))
    }

    fn initialize_with(
        self,
        password: &[u8],
        username: &str,
        hash: String,
        checkpoint: impl Fn(&str) -> io::Result<()>,
    ) -> Result<()> {
        if self.resume {
            return Err("Use the recovery path for a staged installation".into());
        }
        self.destination.require_absent()?;
        new_directory(&self.destination.stage)?;
        self.destination.parent.sync_all()?;
        let dir = private_directory(&self.destination.stage)?;
        let root = proc_path(&dir);
        let ring = Keyring::fresh(Profile::DEFAULT_ENVELOPE)?;
        write_key(&dir, &ring, password, false, "init", &no_fault)?;
        checkpoint("key")?;
        let db_file = create_file(&root.join(DB_FILE))?;
        let db = Database::create(proc_path(&db_file))?;
        let state = State {
            installation: ring.installation,
            generation: 1,
            production: true,
        };
        let id = Uuid::new_v4();
        let wrapped = wrap_user(&ring, 1, id.as_bytes(), &SecretKey::generate()?)?;
        let admin = UserAccount {
            id: id.to_string(),
            username: username.to_owned(),
            password_hash: hash,
            auth_version: 1,
            active: true,
            deletion_pending: false,
            role: UserRole::Admin,
            password_change_required: false,
            encrypted_data_key: STANDARD.encode(wrapped),
        };
        let mut tx = db.begin_write()?;
        tx.set_durability(Durability::Immediate)?;
        state.save(&tx)?;
        crate::metadata::insert_account(&tx, &admin)?;
        tx.open_table(files::FILES)?;
        tx.open_table(files::PENDING)?;
        tx.open_table(files::RETIRED)?;
        tx.commit()?;
        validate_database(&db, &ring)?;
        drop(db);
        db_file.sync_all()?;
        checkpoint("database")?;
        for name in [files::BLOBS_DIR, files::PARTIAL_DIR] {
            let path = root.join(name);
            new_directory(&path)?;
            private_directory(&path)?.sync_all()?;
        }
        create_file(&root.join(".key-management.lock"))?.sync_all()?;
        let mut registration = create_file(&root.join(REGISTRATION))?;
        registration.write_all(&ring.installation)?;
        registration.write_all(self.destination.name.as_encoded_bytes())?;
        registration.sync_all()?;
        dir.sync_all()?;
        checkpoint("ready")?;
        self.publish(checkpoint)
    }

    pub fn recover(self, password: &[u8]) -> Result<()> {
        self.recover_with(password, |_| Ok(()))
    }

    fn recover_with(
        self,
        password: &[u8],
        checkpoint: impl Fn(&str) -> io::Result<()>,
    ) -> Result<()> {
        if !self.resume {
            return Err("Recovery requires init --resume".into());
        }
        let dir = private_directory(&self.destination.stage)?;
        let root = proc_path(&dir);
        let identity = registered_identity(&dir, &self.destination.name)?;
        let key = private_file(&root.join(KEY_FILE), false)?;
        let ring = Keyring::open(&read_envelope(&key)?, password)?;
        if ring.installation != identity {
            return Err("Staged directory registration does not match rfs.key".into());
        }
        let db_file = private_file(&root.join(DB_FILE), false)?;
        let db = redb::ReadOnlyDatabase::open(proc_path(&db_file))?;
        validate_database(&db, &ring)?;
        drop(db);
        for name in [files::BLOBS_DIR, files::PARTIAL_DIR] {
            let path = root.join(name);
            let folder = private_directory(&path)?;
            if fs::read_dir(proc_path(&folder))?
                .next()
                .transpose()?
                .is_some()
            {
                return Err("Staged blob directories must be empty".into());
            }
            folder.sync_all()?;
        }
        private_file(&root.join(".key-management.lock"), false)?.sync_all()?;
        private_file(&root.join(REGISTRATION), false)?.sync_all()?;
        key.sync_all()?;
        db_file.sync_all()?;
        dir.sync_all()?;
        self.publish(checkpoint)
    }

    fn publish(&self, checkpoint: impl Fn(&str) -> io::Result<()>) -> Result<()> {
        self.destination.require_absent()?;
        rename_new(&self.destination.stage, &self.destination.output())?;
        checkpoint("rename")?;
        self.destination.parent.sync_all()?;
        Ok(())
    }
}

fn validate_database(db: &impl ReadableDatabase, ring: &Keyring) -> Result<()> {
    let state = State::load(db)?;
    if !state.production
        || state.generation != 1
        || ring.generations().ne([1])
        || ring.profile != Profile::DEFAULT_ENVELOPE
    {
        return Err("Invalid staged production installation".into());
    }
    verify_users(db, state, ring)?;
    let tx = db.begin_read()?;
    let users = tx.open_table(USERS)?;
    let (id, record) = users
        .iter()?
        .next()
        .transpose()?
        .ok_or("Missing initial administrator")?;
    let admin: UserAccount =
        serde_json::from_str(record.value()).map_err(|_| "Invalid administrator record")?;
    if users.len()? != 1
        || admin.id != id.value()
        || admin.role != UserRole::Admin
        || !admin.active
        || admin.deletion_pending
        || admin.password_change_required
        || admin.auth_version != 1
        || !argon2::PasswordHash::new(&admin.password_hash)
            .is_ok_and(|hash| hash.algorithm.as_str() == "argon2id")
    {
        return Err("Invalid initial administrator".into());
    }
    crate::auth::validate_username(&admin.username)?;
    crate::metadata::check_initial_admin(&tx, &admin)?;
    if !tx.open_table(files::FILES)?.is_empty()?
        || !tx.open_table(files::PENDING)?.is_empty()?
        || !tx.open_table(files::RETIRED)?.is_empty()?
    {
        return Err("Staged file tables must be empty".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_staging_and_existing_destinations_are_never_replaced() {
        let root = std::env::temp_dir().join(format!("rfs039-init-{}", Uuid::new_v4()));
        new_directory(&root).unwrap();
        let target = root.join("data");
        let initializer = Initializer::open(&target, false).unwrap();
        assert!(Initializer::open(&target, false).is_err());
        new_directory(&initializer.destination.stage).unwrap();
        drop(initializer);
        assert!(Initializer::open(&target, false).is_err());
        assert!(
            Initializer::open(&target, true)
                .unwrap()
                .recover(b"synthetic password")
                .is_err()
        );
        assert!(!target.exists());
        new_directory(&target).unwrap();
        fs::write(target.join("legacy"), b"unchanged").unwrap();
        assert!(Initializer::open(&target, false).is_err());
        assert!(Initializer::open(&target, true).is_err());
        assert_eq!(fs::read(target.join("legacy")).unwrap(), b"unchanged");
        std::os::unix::fs::symlink(&target, root.join("link")).unwrap();
        assert!(Initializer::open(&root.join("link/child"), false).is_err());
        assert!(Initializer::open(&root.join("link"), false).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn staged_production_installation_is_verified_and_recoverable() {
        let root = std::env::temp_dir().join(format!("rfs039-init-{}", Uuid::new_v4()));
        new_directory(&root).unwrap();
        let target = root.join("data");
        let master = b"synthetic long master password";
        let password = "synthetic administrator password";
        let initializer = Initializer::open(&target, false).unwrap();
        let error = initializer
            .initialize_with(
                master,
                "administrator",
                crate::auth::hash_password(password).unwrap(),
                |stage| {
                    if stage == "ready" {
                        Err(io::Error::other("injected interruption before rename"))
                    } else {
                        Ok(())
                    }
                },
            )
            .unwrap_err();
        assert!(error.to_string().contains("injected interruption"));
        assert!(!target.exists());
        assert!(Fixture::open_runtime(&target).is_err());
        assert!(Initializer::open(&target, false).is_err());
        let error = Initializer::open(&target, true)
            .unwrap()
            .recover_with(master, |stage| {
                if stage == "rename" {
                    Err(io::Error::other("injected interruption after rename"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("injected interruption after rename")
        );
        assert!(Initializer::open(&target, true).is_err());
        {
            let fixture = Fixture::open_runtime(&target).unwrap();
            assert!(Fixture::open_runtime(&target).is_err());
            assert!(files::OfflineStore::open(&target).is_err());
            fixture.check_key_file().unwrap();
            let (_, ring) = fixture.load(master).unwrap();
            assert!(ring.profile == Profile::HARDENED);
            let (files, fixture) = files::Files::start(fixture, false).unwrap();
            assert!(
                files
                    .login("administrator", "wrong password")
                    .unwrap()
                    .is_none()
            );
            let administrator = files.login("administrator", password).unwrap().unwrap();
            assert_eq!(administrator.role, UserRole::Admin);
            assert!(!administrator.password_change_required);
            let db_user = fixture
                .accounts()
                .get_user(&administrator.id)
                .unwrap()
                .unwrap();
            assert!(!db_user.encrypted_data_key.is_empty());
            assert_ne!(db_user.password_hash, password);
        }
        let reopened = Fixture::open_runtime(&target).unwrap();
        reopened.check_key_file().unwrap();
        drop(reopened);
        for name in [KEY_FILE, DB_FILE, ".key-management.lock", REGISTRATION] {
            assert_eq!(
                fs::metadata(target.join(name)).unwrap().mode() & 0o777,
                0o600
            );
        }
        for name in [files::BLOBS_DIR, files::PARTIAL_DIR] {
            assert_eq!(
                fs::metadata(target.join(name)).unwrap().mode() & 0o777,
                0o700
            );
        }
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o700);
        // The lock is outside the directory and the registration rejects a
        // different basename even if the directory and its contents are intact.
        let renamed = root.join("different-name");
        fs::rename(&target, &renamed).unwrap();
        assert!(Fixture::open_runtime(&renamed).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
