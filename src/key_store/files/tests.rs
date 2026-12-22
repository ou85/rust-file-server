use super::*;

#[test]
fn metadata_is_published_atomically_and_moves_keep_blob() {
    let root = std::env::temp_dir().join(format!("rfs2-metadata-{}", Uuid::new_v4()));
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
    let tx = fixture.db.begin_write().unwrap();
    tx.open_table(crate::metadata::FOLDERS).unwrap();
    tx.commit().unwrap();
    let accounts = fixture.accounts();
    let folder = accounts.ensure_root_folder(&owner).unwrap();
    let child = accounts
        .create_folder(&owner, Some(&folder.id), "child", None)
        .unwrap();
    let files = Arc::new(Files::open(fixture.clone()).unwrap());
    let id = Uuid::new_v4();
    let mut upload = files.begin_upload(&key, &owner, id, None).unwrap();
    upload.set_details(FileDetails {
        filename: "test.txt".into(),
        folder_id: folder.id,
        created_at: 1,
        modified_at: 1,
    });
    upload.push(b"content").unwrap();
    assert!(
        upload
            .commit(
                || false,
                |phase| if phase == "pre-commit" {
                    Err(io::Error::other("fault"))
                } else {
                    Ok(())
                },
                None
            )
            .is_err()
    );
    assert!(files.file_details(&owner, id).unwrap().is_none());
    let mut upload = files.begin_upload(&key, &owner, id, None).unwrap();
    upload.set_details(FileDetails {
        filename: "test.txt".into(),
        folder_id: child.id.clone(),
        created_at: 1,
        modified_at: 1,
    });
    upload.push(b"content").unwrap();
    upload.finish(|| false, None).unwrap();
    assert!(files.delete_empty_folder(&owner, &child.id, None).is_err());
    assert!(
        !files
            .delete_empty_folder("another-owner", &child.id, None)
            .unwrap()
    );
    assert!(
        files
            .update_details(
                "other",
                id,
                files.file_details(&owner, id).unwrap().unwrap()
            )
            .is_err()
    );
    assert!(
        files
            .update_details(
                &owner,
                id,
                FileDetails {
                    filename: "bad".into(),
                    folder_id: "unknown".into(),
                    created_at: 1,
                    modified_at: 2
                }
            )
            .is_err()
    );
    files
        .update_details(
            &owner,
            id,
            FileDetails {
                filename: "renamed.txt".into(),
                folder_id: child.id.clone(),
                created_at: 1,
                modified_at: 2,
            },
        )
        .unwrap();
    let (mut reader, _) = files.open_file(&key, &owner, id).unwrap().unwrap();
    let mut buffer = zeroize::Zeroizing::new(Vec::new());
    reader.read_block(0, &mut buffer).unwrap();
    assert_eq!(&buffer[..], b"content");
    drop(reader);
    assert!(files.delete(&owner, id, || false, None).unwrap());
    assert!(files.file_details(&owner, id).unwrap().is_none());
    assert!(files.delete_empty_folder(&owner, &child.id, None).unwrap());
    drop(files);
    drop(fixture);
    fs::remove_dir_all(root).unwrap();
}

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
    let mut original = files.begin_upload(&key, &owner, id, None).unwrap();
    original.push(b"old").unwrap();
    original.finish(|| false, None).unwrap();
    let mut revisions = std::collections::HashSet::new();
    for point in [
        "finished",
        "file-sync",
        "rename",
        "dir-sync",
        "pre-commit",
        "post-commit",
    ] {
        let mut upload = files.begin_upload(&key, &owner, id, None).unwrap();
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
                    },
                    None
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
    let mut cancelled = files.begin_upload(&key, &owner, id, None).unwrap();
    cancelled.push(b"cancel").unwrap();
    assert!(cancelled.finish(|| true, None).is_err());
    let first = files.begin_upload(&key, &owner, id, None).unwrap();
    let second = files.begin_upload(&key, &owner, id, None).unwrap();
    assert_ne!(first.revision, second.revision);
    first.finish(|| false, None).unwrap();
    assert!(second.finish(|| false, None).is_err());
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
