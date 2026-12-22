use super::*;
use std::os::unix::{fs::PermissionsExt, process::ExitStatusExt};

const PASSWORD: &[u8] = b"RFS2 integrity integration fixture";
const CRASH_ROOT: &str = "RFS038_RECOVERY_TEST_ROOT";

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let root = Self(std::env::temp_dir().join(format!("rfs038-{}", Uuid::new_v4())));
        new_directory(&root.0).unwrap();
        init_fixture(&root.data(), PASSWORD, Profile::STANDARD, None).unwrap();
        root
    }

    fn data(&self) -> PathBuf {
        self.0.join("synthetic")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn owners(fixture: &Fixture) -> (String, String) {
    let tx = fixture.db.begin_read().unwrap();
    let users = tx.open_table(USERS).unwrap();
    let mut rows = users.iter().unwrap();
    let first = rows.next().unwrap().unwrap().0.value().to_owned();
    let second = rows.next().unwrap().unwrap().0.value().to_owned();
    (first, second)
}

fn publish(files: &Arc<Files>, key: &SecretKey, owner: &str, id: Uuid, data: &[u8]) -> String {
    let mut upload = files.begin_upload(key, owner, id, None).unwrap();
    let name = upload.name.clone();
    upload.push(data).unwrap();
    assert_eq!(upload.finish(|| false, None).unwrap(), data.len() as u64);
    name
}

fn scan(files: &Files, key: Option<&SecretKey>) -> Report {
    Scan::new(&files.fixture.db, Some(&files.blobs), Some(&files.partial))
        .unwrap()
        .scan(key, true)
        .unwrap()
        .0
}

fn journal(fixture: &Fixture, table: TableDefinition<&str, &str>, name: &str, owner: &str) {
    let tx = fixture.db.begin_write().unwrap();
    tx.open_table(table).unwrap().insert(name, owner).unwrap();
    tx.commit().unwrap();
}

#[test]
fn verification_authenticates_boundaries_blocks_and_identity_without_writes() {
    let dir = TestDir::new();
    let fixture = Arc::new(Fixture::open(&dir.data()).unwrap());
    let key = fixture.unlock_key(PASSWORD).unwrap();
    let (owner, other) = owners(&fixture);
    let files = Arc::new(Files::open(fixture.clone()).unwrap());
    let blobs = dir.data().join(BLOBS_DIR);
    for size in [0, 1, BLOCK - 1, BLOCK, BLOCK + 1] {
        publish(&files, &key, &owner, Uuid::new_v4(), &vec![42; size]);
    }
    let id = Uuid::new_v4();
    let mut data = vec![17; 2 * BLOCK + 1];
    data[BLOCK..2 * BLOCK].fill(29);
    let name = publish(&files, &key, &owner, id, &data);
    let unrelated = publish(&files, &key, &other, Uuid::new_v4(), &data);
    let path = blobs.join(&name);
    let original = fs::read(&path).unwrap();
    let other_bytes = fs::read(blobs.join(unrelated)).unwrap();
    assert_eq!(scan(&files, None).exit_code(), 0);
    let valid = scan(&files, Some(&key));
    assert_eq!(valid.exit_code(), 0);
    assert_eq!(valid.published, 7);
    assert_eq!(valid.blocks, 11);
    let stride = BLOCK + 16;
    for offset in [
        0,
        4,
        76,
        80,
        96,
        96 + BLOCK,
        original.len() - 32,
        original.len() - 1,
    ] {
        let mut corrupt = original.clone();
        corrupt[offset] ^= 1;
        fs::write(&path, &corrupt).unwrap();
        let structural_error = matches!(offset, 0 | 4 | 76) || offset == original.len() - 32;
        assert_eq!(
            scan(&files, None).exit_code(),
            u8::from(structural_error),
            "offset {offset}"
        );
        assert_eq!(scan(&files, Some(&key)).exit_code(), 1, "offset {offset}");
        assert_eq!(fs::read(&path).unwrap(), corrupt);
    }
    for (first, second) in [
        (
            &original[96 + stride..96 + 2 * stride],
            &original[96..96 + stride],
        ),
        (&original[96..96 + stride], &original[96..96 + stride]),
        (
            &other_bytes[96..96 + stride],
            &original[96 + stride..96 + 2 * stride],
        ),
    ] {
        let mut corrupt = original.clone();
        corrupt[96..96 + stride].copy_from_slice(first);
        corrupt[96 + stride..96 + 2 * stride].copy_from_slice(second);
        fs::write(&path, corrupt).unwrap();
        assert_eq!(scan(&files, None).exit_code(), 0);
        assert_eq!(scan(&files, Some(&key)).exit_code(), 1);
    }
    for bytes in [&original[..original.len() - 1], &other_bytes, &[]] {
        fs::write(&path, bytes).unwrap();
        assert_eq!(scan(&files, None).exit_code(), 1);
        assert_eq!(scan(&files, Some(&key)).exit_code(), 1);
    }
    fs::write(&path, &original).unwrap();
    drop(files);
    drop(fixture);
    let db_path = dir.data().join(DB_FILE);
    let before = fs::read(&db_path).unwrap();
    let offline = OfflineStore::open(&dir.data()).unwrap();
    let ring = offline.unlock(PASSWORD).unwrap();
    assert_eq!(offline.verify(&ring).unwrap(), 0);
    assert!(Fixture::open(&dir.data()).is_err());
    assert_eq!(fs::read(&db_path).unwrap(), before);
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn recovery_retains_unknown_corrupt_and_conflicting_objects() {
    let dir = TestDir::new();
    let fixture = Arc::new(Fixture::open(&dir.data()).unwrap());
    let key = fixture.unlock_key(PASSWORD).unwrap();
    let (owner, other) = owners(&fixture);
    let files = Arc::new(Files::open(fixture.clone()).unwrap());
    let blobs = dir.data().join(BLOBS_DIR);
    let partial = dir.data().join(PARTIAL_DIR);
    let id = Uuid::new_v4();
    let good = publish(&files, &key, &owner, id, b"keep me");
    let retired = publish(&files, &key, &other, Uuid::new_v4(), b"unrelated");
    let missing = publish(&files, &key, &owner, Uuid::new_v4(), b"missing");
    fs::remove_file(blobs.join(&missing)).unwrap();
    let corrupt = publish(&files, &key, &owner, Uuid::new_v4(), b"corrupt");
    fs::write(blobs.join(&corrupt), b"short").unwrap();
    let orphan = blob_name(Uuid::new_v4(), &[90; 32]);
    fs::copy(blobs.join(&good), blobs.join(&orphan)).unwrap();
    fs::write(partial.join("unknown.partial"), b"unknown").unwrap();
    journal(&fixture, RETIRED, &good, &owner);
    let blocked = files
        .begin_upload(&key, &other, Uuid::new_v4(), None)
        .unwrap();
    let blocked_name = blocked.name.clone();
    drop(blocked);
    fs::set_permissions(
        partial.join(&blocked_name),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let both = files
        .begin_upload(&key, &owner, Uuid::new_v4(), None)
        .unwrap();
    let both_name = both.name.clone();
    drop(both);
    journal(&fixture, RETIRED, &both_name, &owner);
    let abandoned = files
        .begin_upload(&key, &owner, Uuid::new_v4(), None)
        .unwrap();
    let abandoned_name = abandoned.name.clone();
    drop(abandoned);
    let mismatch = files
        .begin_upload(&key, &owner, Uuid::new_v4(), None)
        .unwrap();
    let mismatch_name = mismatch.name.clone();
    drop(mismatch);
    fs::copy(blobs.join(&good), partial.join(&mismatch_name)).unwrap();
    let size_mismatch = Uuid::new_v4();
    let size_name = publish(&files, &key, &owner, size_mismatch, b"metadata");
    let tx = fixture.db.begin_write().unwrap();
    tx.open_table(FILES)
        .unwrap()
        .insert(
            size_mismatch.to_string().as_str(),
            serde_json::to_string(&Record {
                owner: owner.clone(),
                revision: parse_name(&size_name).unwrap().1,
                size: 1,
                metadata: None,
            })
            .unwrap()
            .as_str(),
        )
        .unwrap();
    tx.commit().unwrap();
    drop(files);
    drop(fixture);

    let (files, fixture) = Files::start(Fixture::open(&dir.data()).unwrap(), true).unwrap();
    assert!(!partial.join(abandoned_name).exists());
    for name in [&good, &retired, &corrupt, &orphan, &size_name] {
        assert!(blobs.join(name).exists(), "{name}");
    }
    for name in [&blocked_name, &both_name, &mismatch_name, "unknown.partial"] {
        assert!(partial.join(name).exists(), "{name}");
    }
    let report = scan(&files, Some(&key));
    assert_eq!(report.exit_code(), 1);
    assert!(report.defects >= 9);
    assert!(files.open_file(&key, &owner, id).unwrap().is_some());
    drop(files);
    drop(fixture);

    let offline = OfflineStore::open(&dir.data()).unwrap();
    assert_eq!(
        offline.verify(&offline.unlock(PASSWORD).unwrap()).unwrap(),
        1
    );
}

#[test]
fn deletion_and_recovery_resume_after_each_durable_boundary() {
    let dir = TestDir::new();
    let fixture = Arc::new(Fixture::open(&dir.data()).unwrap());
    let key = fixture.unlock_key(PASSWORD).unwrap();
    let (owner, other) = owners(&fixture);
    let mut files = Arc::new(Files::open(fixture.clone()).unwrap());
    let unrelated_id = Uuid::new_v4();
    let unrelated = publish(&files, &key, &other, unrelated_id, b"keep");
    let blobs = dir.data().join(BLOBS_DIR);
    for point in [
        "tombstone",
        "unlink",
        "blob-sync",
        "partial-sync",
        "pre-commit",
        "post-commit",
    ] {
        let id = Uuid::new_v4();
        let revision = publish(&files, &key, &owner, id, b"deleted");
        let mut reader = files.open_file(&key, &owner, id).unwrap().unwrap().0;
        assert!(!files.delete(&other, id, || false, None).unwrap());
        assert!(files.delete(&owner, id, || true, None).is_err());
        assert!(
            files
                .delete_with(
                    &owner,
                    id,
                    || false,
                    |phase| {
                        if point == phase {
                            Err(io::Error::from_raw_os_error(libc::EIO))
                        } else {
                            Ok(())
                        }
                    },
                    None
                )
                .is_err()
        );
        assert!(files.open_file(&key, &owner, id).unwrap().is_none());
        let mut plain = Zeroizing::new(Vec::new());
        reader.read_block(0, &mut plain).unwrap();
        assert_eq!(&plain[..], b"deleted");
        let files = Arc::get_mut(&mut files).unwrap();
        let report = files
            .reconcile(|phase| {
                if phase == "pre-commit" {
                    Err(io::Error::from_raw_os_error(libc::EACCES))
                } else {
                    Ok(())
                }
            })
            .unwrap();
        assert_eq!(
            report.exit_code(),
            if point == "post-commit" { 0 } else { 2 }
        );
        assert!(!blobs.join(&revision).exists());
        assert_eq!(files.reconcile(|_| Ok(())).unwrap().exit_code(), 0);
        assert_eq!(files.reconcile(|_| Ok(())).unwrap().journal, 0);
        assert!(blobs.join(&unrelated).exists());
    }
}

#[test]
fn killed_recovery_releases_exclusive_lock_and_retries() {
    if let Some(data) = std::env::var_os(CRASH_ROOT) {
        let data = Path::new(&data);
        let parent = data.parent().unwrap();
        assert_eq!(parent.parent(), Some(std::env::temp_dir().as_path()));
        assert_eq!(data.file_name().unwrap(), "synthetic");
        let unique = parent
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix("rfs038-")
            .unwrap();
        assert!(canonical_uuid(unique).is_some());
        assert_eq!(
            fs::read(parent.join("kill-recovery-test")).unwrap(),
            b"synthetic test"
        );
        let mut files = Files::open(Arc::new(Fixture::open(data).unwrap())).unwrap();
        files
            .reconcile(|stage| {
                if stage == "unlink" {
                    unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
                }
                Ok(())
            })
            .unwrap();
        panic!("recovery did not reach the crash checkpoint");
    }
    let dir = TestDir::new();
    let fixture = Arc::new(Fixture::open(&dir.data()).unwrap());
    let key = fixture.unlock_key(PASSWORD).unwrap();
    let (owner, _) = owners(&fixture);
    let files = Arc::new(Files::open(fixture.clone()).unwrap());
    let id = Uuid::new_v4();
    let previous = publish(&files, &key, &owner, id, b"old");
    let current = publish(&files, &key, &owner, id, b"new");
    let active = files.begin_upload(&key, &owner, id, None).unwrap();
    let abandoned = active.name.clone();
    assert!(Fixture::open(&dir.data()).is_err());
    assert!(OfflineStore::open(&dir.data()).is_err());
    assert!(dir.data().join(PARTIAL_DIR).join(&abandoned).exists());
    drop(active);
    drop(files);
    drop(fixture);

    fs::write(dir.0.join("kill-recovery-test"), b"synthetic test").unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "key_store::files::integrity::tests::killed_recovery_releases_exclusive_lock_and_retries"])
        .env(CRASH_ROOT, dir.data())
        .status()
        .unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    let (files, fixture) =
        Files::start(Fixture::open_runtime(&dir.data()).unwrap(), false).unwrap();
    assert!(!dir.data().join(PARTIAL_DIR).join(abandoned).exists());
    assert!(!dir.data().join(BLOBS_DIR).join(previous).exists());
    assert!(dir.data().join(BLOBS_DIR).join(current).exists());
    assert_eq!(scan(&files, Some(&key)).exit_code(), 0);
    drop(files);
    drop(fixture);
}
