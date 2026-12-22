use super::*;

const PASSWORD: &[u8] = b"synthetic master password";
const REPLACEMENT: &[u8] = b"synthetic replacement password";

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("rfs035-{}", uuid::Uuid::new_v4()));
        new_directory(&path).unwrap();
        Self(path)
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hit(
    expected_phase: &'static str,
    expected: Boundary,
) -> impl Fn(&'static str, Boundary) -> io::Result<()> {
    move |phase, point| {
        if (phase, point) == (expected_phase, expected) {
            Err(io::Error::from_raw_os_error(libc::ENOSPC))
        } else {
            Ok(())
        }
    }
}

#[test]
fn atomic_key_write_preserves_a_complete_envelope_at_every_boundary() {
    let root = TestDir::new();
    let dir = private_directory(&root.0).unwrap();
    let path = root.0.join(KEY_FILE);
    let mut ring = Keyring::fresh(Profile::STANDARD).unwrap();
    let previous = ring.encode(PASSWORD).unwrap();
    ring.add_generation().unwrap();
    let next = ring.encode(PASSWORD).unwrap();
    for boundary in [
        Boundary::KeyCreated,
        Boundary::KeyWritten,
        Boundary::KeySynced,
        Boundary::KeyVerified,
        Boundary::KeyRenamed,
        Boundary::KeyDirectorySynced,
    ] {
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        sync_bytes(&path, &previous).unwrap();
        assert!(
            publish_key(
                &dir,
                &next,
                true,
                "publish",
                &hit("publish", boundary),
                |read| {
                    assert_eq!(read, next);
                    Ok(())
                }
            )
            .is_err()
        );
        let after = fs::read(&path).unwrap();
        let renamed = matches!(
            boundary,
            Boundary::KeyRenamed | Boundary::KeyDirectorySynced
        );
        assert_eq!(
            &after,
            if renamed { &next } else { &previous },
            "{boundary:?}"
        );
    }
    assert!(ring.same_keys(&Keyring::open(&next, PASSWORD).unwrap()));
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("missing", &path).unwrap();
    assert!(publish_key(&dir, &next, true, "publish", &no_fault, |_| Ok(())).is_err());
    assert!(path.is_symlink());
}

fn decoded_users(store: &Fixture, state: State, ring: &Keyring) -> Vec<(Value, SecretKey)> {
    let tx = store.db.begin_read().unwrap();
    tx.open_table(USERS)
        .unwrap()
        .iter()
        .unwrap()
        .map(|row| {
            let (id, value) = row.unwrap();
            let (owner, mut record, encoded) = user_record(id.value(), value.value()).unwrap();
            record.as_object_mut().unwrap().remove("encrypted_data_key");
            (
                record,
                unwrap_user(ring, state.generation, &owner, &encoded).unwrap(),
            )
        })
        .collect()
}

fn assert_backups(root: &Path, generation: u64, original_envelope: Option<&[u8]>) {
    let mut paths = fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(&format!("generation-{generation}-"))
        })
        .peekable();
    assert!(paths.peek().is_some());
    for path in paths {
        let manifest: Value =
            serde_json::from_slice(&fs::read(path.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["active_generation"], generation);
        for file in [KEY_FILE, DB_FILE] {
            assert_eq!(
                manifest[format!("{file}_sha256")],
                sha256_file(&path.join(file)).unwrap()
            );
        }
        let db = redb::ReadOnlyDatabase::open(path.join(DB_FILE)).unwrap();
        let state = State::load(&db).unwrap();
        assert_eq!(state.generation, generation);
        let envelope = fs::read(path.join(KEY_FILE)).unwrap();
        if let Some(original) = original_envelope {
            assert_eq!(envelope, original);
        }
        let ring = Keyring::open(&envelope, PASSWORD).unwrap();
        assert!(ring.generations().eq(std::iter::once(generation)));
        verify_users(&db, state, &ring).unwrap();
    }
}

#[test]
fn rotate_fixture_recovers_from_transaction_and_backup_boundaries() {
    let root = TestDir::new();
    let data = root.0.join("fixture");
    let backups = root.0.join("backups");
    new_directory(&backups).unwrap();
    init_fixture(&data, PASSWORD, Profile::STANDARD, None).unwrap();
    let original_envelope = fs::read(data.join(KEY_FILE)).unwrap();
    let original = {
        let store = Fixture::open(&data).unwrap();
        assert!(Fixture::open(&data).is_err());
        let (state, ring) = store.load(PASSWORD).unwrap();
        decoded_users(&store, state, &ring)
    };
    for (phase, boundary, generation) in [
        ("before", Boundary::BackupFilesSynced, 1),
        ("before", Boundary::BackupRenamed, 1),
        ("before", Boundary::BackupDirectorySynced, 1),
        ("dual", Boundary::KeyDirectorySynced, 1),
        ("redb", Boundary::BeforeCommit, 1),
        ("redb", Boundary::AfterCommit, 2),
        ("after", Boundary::BackupFilesSynced, 2),
        ("after", Boundary::BackupRenamed, 2),
        ("after", Boundary::BackupDirectorySynced, 2),
        ("prune", Boundary::KeyRenamed, 2),
    ] {
        let store = Fixture::open(&data).unwrap();
        let resume = !matches!(phase, "before" | "dual");
        let result = store.rotate_with(PASSWORD, &backups, resume, &hit(phase, boundary));
        assert_eq!(
            result
                .err()
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(libc::ENOSPC)
        );
        drop(store);
        let store = Fixture::open(&data).unwrap();
        assert_eq!(
            State::load(&store.db).unwrap().generation,
            generation,
            "{phase} {boundary:?}"
        );
        if phase == "after" {
            let (_, _, generations) = Keyring::inspect(&store.key_bytes().unwrap()).unwrap();
            assert_eq!(generations, 1..=2, "{boundary:?}");
        }
    }
    let store = Fixture::open(&data).unwrap();
    assert_eq!(store.rotate(PASSWORD, &backups, true).unwrap(), 2);
    let (state, ring) = store.load(PASSWORD).unwrap();
    assert_eq!(ring.generations().collect::<Vec<_>>(), [2]);
    for ((record, key), (before, old)) in decoded_users(&store, state, &ring).iter().zip(&original)
    {
        assert_eq!(record, before);
        assert!(key.matches(old));
    }
    assert_backups(&backups, 1, Some(&original_envelope));
    assert_backups(&backups, 2, None);
    store.change_password(PASSWORD, REPLACEMENT, None).unwrap();
    assert!(store.verify(PASSWORD).is_err());
    assert_eq!(store.verify(REPLACEMENT).unwrap(), 2);
    assert!(ring.same_keys(&Keyring::open(&store.key_bytes().unwrap(), REPLACEMENT).unwrap()));
    drop(store);
    // Absence must not generate a replacement key.
    fs::remove_file(data.join(KEY_FILE)).unwrap();
    let store = Fixture::open(&data).unwrap();
    assert!(store.verify(PASSWORD).is_err());
    assert!(!data.join(KEY_FILE).exists());
}

#[test]
fn mismatch_is_detected_before_writing() {
    let root = TestDir::new();
    let data = root.0.join("fixture");
    let backups = root.0.join("backups");
    new_directory(&backups).unwrap();
    init_fixture(&data, PASSWORD, Profile::STANDARD, None).unwrap();
    let store = Fixture::open(&data).unwrap();
    let mut state = State::load(&store.db).unwrap();
    let bytes = store.key_bytes().unwrap();
    state.generation += 1;
    let tx = store.db.begin_write().unwrap();
    state.save(&tx).unwrap();
    tx.commit().unwrap();
    assert!(store.rotate(PASSWORD, &backups, true).is_err());
    assert_eq!(store.key_bytes().unwrap(), bytes);
    assert_eq!(fs::read_dir(&backups).unwrap().count(), 0);
}

impl Fixture {
    pub(crate) fn add_login_test_account(
        &self,
        master: &[u8],
        username: &str,
        hash: &str,
        role: crate::domain::UserRole,
        active: bool,
    ) -> crate::domain::UserAccount {
        let (state, ring) = self.load(master).unwrap();
        let id = uuid::Uuid::new_v4();
        let envelope = wrap_user(
            &ring,
            state.generation,
            id.as_bytes(),
            &SecretKey::generate().unwrap(),
        )
        .unwrap();
        let user = crate::domain::UserAccount {
            id: id.to_string(),
            username: username.into(),
            role,
            password_hash: hash.into(),
            auth_version: 1,
            active,
            deletion_pending: false,
            password_change_required: false,
            encrypted_data_key: STANDARD.encode(envelope),
        };
        self.accounts().create_user(&user, None).unwrap();
        user
    }
}
