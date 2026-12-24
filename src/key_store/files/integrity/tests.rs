use super::*;
use redb::ReadableTableMetadata;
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
    let name = upload.pending.name.clone();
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
    let blocked_name = blocked.pending.name.clone();
    blocked.leave_for_recovery();
    fs::set_permissions(
        partial.join(&blocked_name),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let both = files
        .begin_upload(&key, &owner, Uuid::new_v4(), None)
        .unwrap();
    let both_name = both.pending.name.clone();
    both.leave_for_recovery();
    journal(&fixture, RETIRED, &both_name, &owner);
    let abandoned = files
        .begin_upload(&key, &owner, Uuid::new_v4(), None)
        .unwrap();
    let abandoned_name = abandoned.pending.name.clone();
    abandoned.leave_for_recovery();
    let mismatch = files
        .begin_upload(&key, &owner, Uuid::new_v4(), None)
        .unwrap();
    let mismatch_name = mismatch.pending.name.clone();
    mismatch.leave_for_recovery();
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
                    None,
                    DeletionScope::File,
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
    let abandoned = active.pending.name.clone();
    assert!(Fixture::open(&dir.data()).is_err());
    assert!(OfflineStore::open(&dir.data()).is_err());
    assert!(dir.data().join(PARTIAL_DIR).join(&abandoned).exists());
    active.leave_for_recovery();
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

#[test]
fn account_recovery_preserves_contradictory_and_unrelated_publications() {
    let dir =
        TestDir(std::env::temp_dir().join(format!("rfs-account-recovery-{}", Uuid::new_v4())));
    new_directory(&dir.0).unwrap();
    let data = dir.data();
    crate::key_store::initialization::Initializer::open(&data, false)
        .unwrap()
        .initialize(
            PASSWORD,
            "operator",
            crate::auth::hash_password("synthetic administrator password").unwrap(),
        )
        .unwrap();
    let fixture = Fixture::open_runtime(&data).unwrap();
    let key = fixture.unlock_key(PASSWORD).unwrap();
    let (files, fixture) = Files::start(fixture, false).unwrap();
    let files = Arc::new(files);
    let create = |name: &str| {
        files
            .create_account(
                &key,
                name.into(),
                String::new(),
                crate::domain::UserRole::User,
                None,
            )
            .unwrap()
    };
    let mut contradictory = create("contradictory");
    let mut pending = create("pending");
    let unrelated = create("unrelated");

    let keep = Uuid::new_v4();
    let remove = Uuid::new_v4();
    let other = Uuid::new_v4();
    let keep_blob = publish(
        &files,
        &key,
        &contradictory.id,
        keep,
        b"retain contradictory",
    );
    let remove_blob = publish(
        &files,
        &key,
        &pending.id,
        remove,
        b"finish pending deletion",
    );
    let other_blob = publish(&files, &key, &unrelated.id, other, b"retain unrelated");

    contradictory.deletion_pending = true;
    pending.active = false;
    pending.deletion_pending = true;
    for account in [&mut contradictory, &mut pending] {
        fixture.accounts().update_account(account, None).unwrap();
    }
    let snapshot = |fixture: &Fixture, owner: &UserAccount, file: Uuid| {
        let tx = fixture.db.begin_read().unwrap();
        [
            (USERS, owner.id.clone()),
            (crate::metadata::USERNAMES, owner.username.clone()),
            (
                crate::metadata::FOLDERS,
                crate::metadata::root_folder_id(&owner.id),
            ),
            (FILES, file.to_string()),
        ]
        .map(|(table, id)| {
            tx.open_table(table)
                .unwrap()
                .get(id.as_str())
                .unwrap()
                .unwrap()
                .value()
                .to_owned()
        })
    };
    let before = snapshot(&fixture, &contradictory, keep);
    let other_before = snapshot(&fixture, &unrelated, other);

    // Check the tombstone transaction independently of the outer account check.
    let error = files
        .delete_with(
            &contradictory.id,
            keep,
            || false,
            |_| panic!("contradictory account must not commit a tombstone"),
            None,
            DeletionScope::PendingAccount,
        )
        .unwrap_err();
    assert!(error.to_string().contains("Contradictory account state"));
    drop((files, fixture));

    let blobs = data.join(BLOBS_DIR);
    for _ in 0..2 {
        let (files, fixture) = Files::start(Fixture::open_runtime(&data).unwrap(), false).unwrap();
        assert_eq!(snapshot(&fixture, &contradictory, keep), before);
        assert_eq!(snapshot(&fixture, &unrelated, other), other_before);
        assert!(fixture.accounts().get_user(&pending.id).unwrap().is_none());
        assert!(
            fixture
                .accounts()
                .root_folder(&pending.id)
                .unwrap()
                .is_none()
        );
        assert!(
            files
                .open_file(&key, &pending.id, remove)
                .unwrap()
                .is_none()
        );
        assert!(!blobs.join(&remove_blob).exists());

        for (owner, id, name, expected) in [
            (
                &contradictory.id,
                keep,
                &keep_blob,
                b"retain contradictory".as_slice(),
            ),
            (
                &unrelated.id,
                other,
                &other_blob,
                b"retain unrelated".as_slice(),
            ),
        ] {
            assert!(blobs.join(name).exists());
            let (mut reader, _) = files.open_file(&key, owner, id).unwrap().unwrap();
            let mut plain = Zeroizing::new(Vec::new());
            reader.read_block(0, &mut plain).unwrap();
            assert_eq!(plain.as_slice(), expected);
        }
        let tx = fixture.db.begin_read().unwrap();
        assert!(tx.open_table(RETIRED).unwrap().is_empty().unwrap());
    }
}

#[test]
fn full_verification_reports_metadata_defects_in_the_read_snapshot() {
    let dir =
        TestDir(std::env::temp_dir().join(format!("rfs-metadata-snapshot-{}", Uuid::new_v4())));
    new_directory(&dir.0).unwrap();
    let data = dir.data();
    crate::key_store::initialization::Initializer::open(&data, false)
        .unwrap()
        .initialize(
            PASSWORD,
            "operator",
            crate::auth::hash_password("synthetic admin password").unwrap(),
        )
        .unwrap();
    let fixture = Fixture::open_runtime(&data).unwrap();
    let key = fixture.unlock_key(PASSWORD).unwrap();
    let (files, fixture) = Files::start(fixture, false).unwrap();
    let files = Arc::new(files);
    let owner = fixture
        .accounts()
        .get_user_by_username("operator")
        .unwrap()
        .unwrap();
    let mut pending = files
        .create_account(
            &key,
            "pending-check".into(),
            String::new(),
            crate::domain::UserRole::User,
            None,
        )
        .unwrap();
    let parent = fixture
        .accounts()
        .create_folder(&owner.id, None, "parent", None)
        .unwrap();
    let child = fixture
        .accounts()
        .create_folder(&owner.id, Some(&parent.id), "child", None)
        .unwrap();
    let id = Uuid::new_v4();
    let mut upload = files.begin_upload(&key, &owner.id, id, None).unwrap();
    let name = upload.pending.name.clone();
    upload.set_details(FileDetails {
        filename: "data.txt".into(),
        folder_id: child.id.clone(),
        created_at: 1,
        modified_at: 1,
    });
    upload.push(b"authenticated content").unwrap();
    upload.finish(|| false, None).unwrap();
    publish(
        &files,
        &key,
        &pending.id,
        Uuid::new_v4(),
        b"pending legacy file",
    );
    pending.active = false;
    pending.deletion_pending = true;
    fixture
        .accounts()
        .update_account(&mut pending, None)
        .unwrap();

    let scan = Scan::new(&fixture.db, Some(&files.blobs), Some(&files.partial)).unwrap();
    let mut initial = Report::default();
    scan.verify_metadata(&mut initial).unwrap();
    assert_eq!(initial.exit_code(), 0);

    let file_id = id.to_string();
    let file = lookup(scan.published.as_ref(), &file_id).unwrap().unwrap();
    let file_with = |owner: &str, folder: &str| {
        let mut record: Record = serde_json::from_str(&file).unwrap();
        record.owner = owner.to_owned();
        record.metadata.as_mut().unwrap().folder_id = folder.to_owned();
        serde_json::to_string(&record).unwrap()
    };
    let folder_with = |folder: &FolderMetadata, owner: &str, parent: Option<&str>| {
        let mut folder = folder.clone();
        folder.owner_id = owner.to_owned();
        folder.parent_id = parent.map(str::to_owned);
        serde_json::to_string(&folder).unwrap()
    };
    let mut duplicate = pending.clone();
    duplicate.username = owner.username.clone();
    let missing = Uuid::new_v4().to_string();
    let foreign_root = root_folder_id(&pending.id);
    for (case, table, row, value) in [
        (
            "missing index entry",
            USERNAMES,
            owner.username.as_str(),
            None,
        ),
        (
            "index points to wrong account",
            USERNAMES,
            owner.username.as_str(),
            Some(pending.id.clone()),
        ),
        (
            "dangling index entry",
            USERNAMES,
            "dangling",
            Some(missing.clone()),
        ),
        (
            "duplicate username",
            USERS,
            pending.id.as_str(),
            Some(serde_json::to_string(&duplicate).unwrap()),
        ),
        (
            "missing file owner",
            FILES,
            file_id.as_str(),
            Some(file_with(&missing, &child.id)),
        ),
        (
            "missing file folder",
            FILES,
            file_id.as_str(),
            Some(file_with(&owner.id, &missing)),
        ),
        (
            "foreign file folder",
            FILES,
            file_id.as_str(),
            Some(file_with(&owner.id, &foreign_root)),
        ),
        (
            "missing folder owner",
            FOLDERS,
            child.id.as_str(),
            Some(folder_with(&child, &missing, Some(&parent.id))),
        ),
        (
            "missing folder parent",
            FOLDERS,
            child.id.as_str(),
            Some(folder_with(&child, &owner.id, Some(&missing))),
        ),
        (
            "foreign folder parent",
            FOLDERS,
            child.id.as_str(),
            Some(folder_with(&child, &owner.id, Some(&foreign_root))),
        ),
        (
            "invalid root",
            FOLDERS,
            child.id.as_str(),
            Some(folder_with(&child, &owner.id, None)),
        ),
        (
            "cycle",
            FOLDERS,
            parent.id.as_str(),
            Some(folder_with(&parent, &owner.id, Some(&child.id))),
        ),
    ] {
        let original =
            lookup(optional_table(&scan.snapshot, table).unwrap().as_ref(), row).unwrap();
        let write = |value: Option<&str>| {
            let tx = fixture.db.begin_write().unwrap();
            if let Some(value) = value {
                tx.open_table(table).unwrap().insert(row, value).unwrap();
            } else {
                tx.open_table(table).unwrap().remove(row).unwrap();
            }
            tx.commit().unwrap();
        };
        write(value.as_deref());
        let mut current = Report::default();
        Scan::new(&fixture.db, None, None)
            .unwrap()
            .verify_metadata(&mut current)
            .unwrap();
        assert_eq!(current.exit_code(), 1, "{case}");
        let mut original_snapshot = Report::default();
        scan.verify_metadata(&mut original_snapshot).unwrap();
        assert_eq!(
            original_snapshot.exit_code(),
            0,
            "{case} changed the original snapshot"
        );
        write(original.as_deref());
    }

    let tx = fixture.db.begin_write().unwrap();
    let bad_file = file_with(&owner.id, &missing);
    tx.open_table(FILES)
        .unwrap()
        .insert(file_id.as_str(), bad_file.as_str())
        .unwrap();
    tx.commit().unwrap();
    drop(scan);
    drop(files);
    drop(fixture);

    let blob = data.join(BLOBS_DIR).join(name);
    let db_path = data.join(DB_FILE);
    let before = (fs::read(&db_path).unwrap(), fs::read(&blob).unwrap());
    let offline = OfflineStore::open(&data).unwrap();
    let ring = offline.unlock(PASSWORD).unwrap();
    assert_eq!(offline.verify(&ring).unwrap(), 1);
    assert_eq!(
        (fs::read(db_path).unwrap(), fs::read(blob).unwrap()),
        before
    );
}

#[test]
fn full_verification_accepts_mixed_legacy_fixture_metadata() {
    let dir = TestDir::new();
    let fixture = Arc::new(Fixture::open(&dir.data()).unwrap());
    let key = fixture.unlock_key(PASSWORD).unwrap();
    let (owner, _) = owners(&fixture);
    let files = Arc::new(Files::open(fixture.clone()).unwrap());
    files
        .create_account(
            &key,
            "indexed-user".into(),
            String::new(),
            crate::domain::UserRole::User,
            None,
        )
        .unwrap();
    fixture.accounts().ensure_root_folder(&owner).unwrap();
    publish(&files, &key, &owner, Uuid::new_v4(), b"legacy data");
    drop((files, fixture));
    let offline = OfflineStore::open(&dir.data()).unwrap();
    let ring = offline.unlock(PASSWORD).unwrap();
    assert_eq!(offline.verify(&ring).unwrap(), 0);
}

fn damage_first_block(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    bytes[96] ^= 1;
    fs::write(path, bytes).unwrap();
}

#[test]
fn scrub_keeps_defects_after_rename_and_move() {
    let dir = TestDir::new();
    let fixture = Arc::new(Fixture::open(&dir.data()).unwrap());
    let key = fixture.unlock_key(PASSWORD).unwrap();
    let files = Arc::new(Files::open(fixture.clone()).unwrap());
    let owner = files
        .create_account(
            &key,
            "scrub-owner".into(),
            String::new(),
            crate::domain::UserRole::User,
            None,
        )
        .unwrap();
    let folder = fixture
        .accounts()
        .create_folder(&owner.id, None, "destination", None)
        .unwrap();
    let id = Uuid::new_v4();
    let name = publish(&files, &key, &owner.id, id, b"content");
    damage_first_block(&dir.data().join(BLOBS_DIR).join(name));

    for (folder_id, filename) in [
        (None, Some("renamed.txt")),
        (Some(folder.id.as_str()), None),
    ] {
        let mut edited = false;
        let report = files
            .scrub_pass(&key, |bytes| {
                if bytes == b"content".len() as u64 + 16 {
                    assert!(!edited);
                    files
                        .edit_files(&owner.id, &[id], folder_id, filename, None)
                        .unwrap();
                    edited = true;
                }
                true
            })
            .unwrap()
            .unwrap();
        assert!(edited);
        assert_eq!(report.defects, 1);
        assert_eq!(report.io_errors, 0);
    }

    // The pacing callback can still cancel before a block is read.
    assert!(
        files
            .scrub_pass(&key, |bytes| bytes == 128)
            .unwrap()
            .is_none()
    );
}

#[test]
fn scrub_discards_defects_after_replacement_or_deletion() {
    let dir = TestDir::new();
    let fixture = Arc::new(Fixture::open(&dir.data()).unwrap());
    let key = fixture.unlock_key(PASSWORD).unwrap();
    let (owner, _) = owners(&fixture);
    let files = Arc::new(Files::open(fixture).unwrap());

    for replace in [true, false] {
        let id = Uuid::new_v4();
        let name = publish(&files, &key, &owner, id, b"content");
        damage_first_block(&dir.data().join(BLOBS_DIR).join(name));
        let mut changed = false;
        let report = files
            .scrub_pass(&key, |bytes| {
                if bytes == b"content".len() as u64 + 16 {
                    assert!(!changed);
                    if replace {
                        publish(&files, &key, &owner, id, b"replacement");
                    } else {
                        assert!(files.delete(&owner, id, || false, None).unwrap());
                    }
                    changed = true;
                }
                true
            })
            .unwrap()
            .unwrap();
        assert!(changed);
        assert_eq!(report.exit_code(), 0);
        assert_eq!(report.published, 0);
        if replace {
            assert!(files.delete(&owner, id, || false, None).unwrap());
        }
    }
}

#[test]
fn abandoned_upload_cleanup_preserves_active_and_published_revisions() {
    let dir = TestDir::new();
    let fixture = Arc::new(Fixture::open(&dir.data()).unwrap());
    let key = fixture.unlock_key(PASSWORD).unwrap();
    let (owner, _) = owners(&fixture);
    let files = Arc::new(Files::open(fixture.clone()).unwrap());
    let id = Uuid::new_v4();
    let published = publish(&files, &key, &owner, id, b"published");
    let active = files.begin_upload(&key, &owner, id, None).unwrap();
    let active_name = active.pending.name.clone();
    let mut abandoned = files.begin_upload(&key, &owner, id, None).unwrap();
    let abandoned_name = abandoned.pending.name.clone();
    abandoned.push(&vec![1; BLOCK + 1]).unwrap();
    drop(abandoned);

    let partials = dir.data().join(PARTIAL_DIR);
    assert!(!partials.join(&abandoned_name).exists());
    assert!(partials.join(&active_name).exists());
    assert!(dir.data().join(BLOBS_DIR).join(&published).exists());
    let tx = fixture.db.begin_read().unwrap();
    let pending = tx.open_table(PENDING).unwrap();
    assert!(pending.get(abandoned_name.as_str()).unwrap().is_none());
    assert_eq!(
        pending.get(active_name.as_str()).unwrap().unwrap().value(),
        owner
    );
    drop(tx);
    drop(active);

    let blocked = files.begin_upload(&key, &owner, id, None).unwrap();
    let blocked_name = blocked.pending.name.clone();
    let blocked_path = partials.join(&blocked_name);
    fs::set_permissions(&blocked_path, fs::Permissions::from_mode(0o644)).unwrap();
    drop(blocked);
    assert!(blocked_path.exists());
    let tx = fixture.db.begin_read().unwrap();
    assert!(
        tx.open_table(PENDING)
            .unwrap()
            .get(blocked_name.as_str())
            .unwrap()
            .is_some()
    );
    drop(tx);
    fs::set_permissions(&blocked_path, fs::Permissions::from_mode(0o600)).unwrap();

    // The next recovery can retry a cleanup that was refused at runtime.
    drop((files, fixture));
    let (files, fixture) = Files::start(Fixture::open(&dir.data()).unwrap(), true).unwrap();
    assert!(!blocked_path.exists());
    assert!(files.open_file(&key, &owner, id).unwrap().is_some());
    assert!(
        fixture
            .db
            .begin_read()
            .unwrap()
            .open_table(PENDING)
            .unwrap()
            .is_empty()
            .unwrap()
    );
}
