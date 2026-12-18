use super::*;

#[test]
fn durable_publication_checkpoints_keep_previous_revision_until_commit() {
    let root = std::env::temp_dir().join(format!("rfs2-publication-{}", Uuid::new_v4()));
    let password = b"fixture master password";
    init_fixture(&root, password, Profile::STANDARD, None).unwrap();
    let fixture = Arc::new(Fixture::open(&root).unwrap());
    let key = fixture.unlock_key(password).unwrap();
    let owner = {
        let tx = fixture.db.begin_read().unwrap();
        tx.open_table(USERS)
            .unwrap()
            .iter()
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .0
            .value()
            .to_owned()
    };
    let files = Arc::new(Files::open(fixture.clone()).unwrap());
    let id = Uuid::new_v4();
    let mut original = files.begin_upload(&key, &owner, id).unwrap();
    original.push(b"old").unwrap();
    original.finish(|| false).unwrap();
    let mut revisions = std::collections::HashSet::new();
    for point in [
        "finished",
        "file-sync",
        "rename",
        "dir-sync",
        "pre-commit",
        "post-commit",
    ] {
        let mut upload = files.begin_upload(&key, &owner, id).unwrap();
        assert!(revisions.insert(upload.revision));
        upload.push(b"new").unwrap();
        assert!(
            upload
                .commit(
                    || false,
                    |phase| {
                        if point == phase {
                            Err(io::Error::from_raw_os_error(libc::ENOSPC))
                        } else {
                            Ok(())
                        }
                    }
                )
                .is_err()
        );
        let (mut reader, _) = files.open_file(&key, &owner, id).unwrap().unwrap();
        let mut plain = zeroize::Zeroizing::new(Vec::new());
        reader.read_block(0, &mut plain).unwrap();
        assert_eq!(
            &plain[..],
            if point == "post-commit" {
                b"new"
            } else {
                b"old"
            }
        );
    }
    let mut cancelled = files.begin_upload(&key, &owner, id).unwrap();
    cancelled.push(b"cancel").unwrap();
    assert!(cancelled.finish(|| true).is_err());
    let first = files.begin_upload(&key, &owner, id).unwrap();
    let second = files.begin_upload(&key, &owner, id).unwrap();
    assert_ne!(first.revision, second.revision);
    first.finish(|| false).unwrap();
    assert!(second.finish(|| false).is_err());
    drop(files);
    drop(fixture);
    let reopened = Arc::new(Fixture::open(&root).unwrap());
    let mut files = Files::open(reopened.clone()).unwrap();
    assert_eq!(files.open_file(&key, &owner, id).unwrap().unwrap().1, 0);
    let read = reopened.db.begin_read().unwrap();
    assert!(
        read.open_table(PENDING)
            .unwrap()
            .iter()
            .unwrap()
            .next()
            .is_some()
    );
    drop(read);
    files.reconcile(|_| Ok(())).unwrap();
    let tx = reopened.db.begin_read().unwrap();
    assert!(
        tx.open_table(PENDING)
            .unwrap()
            .iter()
            .unwrap()
            .next()
            .is_none()
    );
    assert!(
        tx.open_table(RETIRED)
            .unwrap()
            .iter()
            .unwrap()
            .next()
            .is_none()
    );
    assert_eq!(fs::read_dir(root.join(BLOBS_DIR)).unwrap().count(), 1);
    assert_eq!(fs::read_dir(root.join(PARTIAL_DIR)).unwrap().count(), 0);
    drop(tx);
    drop(files);
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}
