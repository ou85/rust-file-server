use super::*;
use crate::{
    domain::FolderMetadata,
    metadata::{FOLDERS, USERNAMES, root_folder_id},
};
use rust_file_server::rfs2_file::{BLOCK, check_partial, check_structure};
use std::collections::{HashMap, HashSet};
use zeroize::{Zeroize, Zeroizing};

type Table = redb::ReadOnlyTable<&'static str, &'static str>;

#[derive(Default)]
pub(super) struct Report {
    published: u64,
    blocks: u64,
    journal: u64,
    recovered: u64,
    defects: u64,
    io_errors: u64,
}

impl Report {
    fn defect(&mut self, object: &str, reason: impl std::fmt::Display) {
        self.defects += 1;
        eprintln!("{object}: {reason}");
    }

    fn error(&mut self, object: &str, error: &(dyn Error + 'static)) {
        if let Some(error) = error.downcast_ref::<io::Error>()
            && !matches!(
                error.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof | io::ErrorKind::NotFound
            )
            && error.raw_os_error() != Some(libc::ELOOP)
        {
            self.io_errors += 1;
            eprintln!("{object}: I/O failure: {error}");
        } else {
            self.defect(object, error);
        }
    }

    fn summary(&self, mode: &str) -> String {
        format!(
            "RFS2 {mode}: published={} authenticated_blocks={} journal={} recovered={} defects={} io_errors={}",
            self.published, self.blocks, self.journal, self.recovered, self.defects, self.io_errors
        )
    }

    fn exit_code(&self) -> u8 {
        if self.io_errors != 0 {
            2
        } else {
            u8::from(self.defects != 0)
        }
    }
}

pub(super) fn canonical_uuid(text: &str) -> Option<Uuid> {
    let uuid = Uuid::parse_str(text).ok()?;
    (uuid.to_string() == text).then_some(uuid)
}

fn parse_name(name: &str) -> Option<(Uuid, [u8; 32])> {
    let (id, suffix) = name.split_at_checked(36)?;
    let file = canonical_uuid(id)?;
    let revision = hex::decode(suffix.strip_prefix('-')?)
        .ok()?
        .try_into()
        .ok()?;
    (blob_name(file, &revision) == name).then_some((file, revision))
}

fn optional_open(path: &Path, open: impl FnOnce(&Path) -> Result<File>) -> Result<Option<File>> {
    match open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if missing(&*error) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn missing(error: &(dyn Error + 'static)) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
}

struct Scan<'a> {
    snapshot: redb::ReadTransaction,
    state: State,
    published: Option<Table>,
    pending: Option<Table>,
    retired: Option<Table>,
    users: Table,
    blobs: Option<&'a File>,
    partial: Option<&'a File>,
}

fn optional_table(
    tx: &redb::ReadTransaction,
    definition: TableDefinition<&'static str, &'static str>,
) -> Result<Option<Table>> {
    match tx.open_table(definition) {
        Ok(table) => Ok(Some(table)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn lookup(table: Option<&Table>, key: &str) -> Result<Option<String>> {
    Ok(match table {
        Some(table) => table.get(key)?.map(|value| value.value().to_owned()),
        None => None,
    })
}

impl<'a> Scan<'a> {
    fn new(
        db: &impl ReadableDatabase,
        blobs: Option<&'a File>,
        partial: Option<&'a File>,
    ) -> Result<Self> {
        let snapshot = db.begin_read()?;
        Ok(Self {
            state: State::load_snapshot(&snapshot)?,
            published: optional_table(&snapshot, FILES)?,
            pending: optional_table(&snapshot, PENDING)?,
            retired: optional_table(&snapshot, RETIRED)?,
            users: snapshot.open_table(USERS)?,
            snapshot,
            blobs,
            partial,
        })
    }

    fn verify_metadata(&self, report: &mut Report) -> Result<()> {
        let usernames = optional_table(&self.snapshot, USERNAMES)?;
        let folder_table = optional_table(&self.snapshot, FOLDERS)?;
        if self.state.production {
            if usernames.is_none() {
                report.defect("usernames", "missing username index");
            }
            if folder_table.is_none() {
                report.defect("folders", "missing folder table");
            }
        }

        let mut accounts = HashMap::new();
        for row in self.users.iter()? {
            let (id, value) = row?;
            match serde_json::from_str::<UserAccount>(value.value()) {
                Ok(user) if user.id == id.value() && canonical_uuid(&user.id).is_some() => {
                    accounts.insert(user.id, user.username);
                }
                _ => report.defect(
                    &format!("user {:?}", id.value()),
                    "invalid account metadata",
                ),
            }
        }
        let mut folders = HashMap::new();
        if let Some(table) = folder_table {
            for row in table.iter()? {
                let (id, value) = row?;
                match serde_json::from_str::<FolderMetadata>(value.value()) {
                    Ok(folder) if folder.id == id.value() => {
                        folders.insert(folder.id.clone(), folder);
                    }
                    _ => report.defect(
                        &format!("folder {:?}", id.value()),
                        "invalid folder metadata",
                    ),
                }
            }
        }

        let mut seen = HashSet::new();
        for (id, username) in &accounts {
            let object = format!("user {id}");
            if !seen.insert(username) {
                report.defect(&object, format_args!("duplicate username {username:?}"));
            }
            // Legacy fixtures can mix accounts with and without these links.
            // Only production promises complete links in both directions.
            if self.state.production {
                if lookup(usernames.as_ref(), username)?.as_deref() != Some(id.as_str()) {
                    report.defect(
                        &object,
                        "username index entry missing or points to a different account",
                    );
                }
                if !folders.contains_key(&root_folder_id(id)) {
                    report.defect(&object, "account root folder missing");
                }
            }
        }
        if let Some(usernames) = usernames {
            for row in usernames.iter()? {
                let (username, id) = row?;
                if accounts.get(id.value()).map(String::as_str) != Some(username.value()) {
                    report.defect(
                        &format!("username index {:?}", username.value()),
                        "target missing or username differs",
                    );
                }
            }
        }
        verify_folders(&folders, &accounts, report);
        if let Some(published) = &self.published {
            for row in published.iter()? {
                let (id, value) = row?;
                let Ok(record) = serde_json::from_str::<Record>(value.value()) else {
                    // The blob pass already reports malformed file records.
                    continue;
                };
                let object = format!("file {:?}", id.value());
                if !accounts.contains_key(&record.owner) {
                    report.defect(&object, "file owner missing or invalid");
                }
                if let Some(details) = record.metadata {
                    match folders.get(&details.folder_id) {
                        None => report.defect(&object, "referenced folder missing or invalid"),
                        Some(folder) if folder.owner_id != record.owner => {
                            report.defect(&object, "file and folder owners differ");
                        }
                        Some(_) => {}
                    }
                }
            }
        }
        Ok(())
    }

    fn identity(&self, file: Uuid, revision: [u8; 32], owner: &str) -> Result<Identity> {
        let owner_id = canonical_uuid(owner).ok_or("Invalid owner ID")?;
        let row = self.users.get(owner)?.ok_or("Unknown owner")?;
        user_record(owner, row.value())?;
        Ok(Identity {
            installation: self.state.installation,
            file: *file.as_bytes(),
            owner: *owner_id.as_bytes(),
            revision,
        })
    }

    fn scan(&self, root: Option<&SecretKey>, inspect_journal: bool) -> Result<(Report, bool)> {
        let mut report = Report::default();
        let mut canonical_keys = true;
        let mut buffer = Zeroizing::new(Vec::with_capacity(if root.is_some() { BLOCK } else { 0 }));
        if let Some(root) = root {
            for row in self.users.iter()? {
                let (id, value) = row?;
                let result = (|| -> Result<()> {
                    canonical_uuid(id.value()).ok_or("Invalid owner ID")?;
                    let (id, _, envelope) = user_record(id.value(), value.value())?;
                    open_user(
                        root,
                        &self.state.installation,
                        self.state.generation,
                        &id,
                        &envelope,
                    )?;
                    Ok(())
                })();
                if let Err(error) = result {
                    report.error(&format!("user {:?}", id.value()), &*error);
                }
            }
        }
        if let Some(published) = &self.published {
            for row in published.iter()? {
                let (id, record) = row?;
                let Some(file) = canonical_uuid(id.value()) else {
                    canonical_keys = false;
                    report.defect(
                        &format!("file {:?}", id.value()),
                        "invalid published file ID",
                    );
                    continue;
                };
                report.published += 1;
                let mut object = format!("file {file}");
                let result = (|| -> Result<()> {
                    let record: Record = serde_json::from_str(record.value())
                        .map_err(|_| "Invalid published metadata")?;
                    let name = blob_name(file, &record.revision);
                    object = name.clone();
                    let identity = self.identity(file, record.revision, &record.owner)?;
                    let dir = self.blobs.ok_or("Published blob directory missing")?;
                    let input = private_file(&proc_path(dir).join(&name), false)?;
                    self.check(
                        input,
                        identity,
                        Some(record.size),
                        root,
                        &mut buffer,
                        &mut report,
                    )?;
                    Ok(())
                })();
                if let Err(error) = result {
                    report.error(&object, &*error);
                }
            }
        }
        if inspect_journal {
            for (table, upload) in [(&self.pending, true), (&self.retired, false)] {
                let Some(table) = table else { continue };
                for row in table.iter()? {
                    let (name, owner) = row?;
                    let (name, owner) = (name.value(), owner.value());
                    report.journal += 1;
                    let object = journal_label(name, upload);
                    let result = (|| -> Result<()> {
                        let identity =
                            self.journal_identity(name, owner, upload, canonical_keys)?;
                        let paths = self.check_journal_paths(name, identity, upload)?;
                        if let (Some(path), Some(root)) = (paths.blob, root) {
                            self.check(
                                private_file(&path, false)?,
                                identity,
                                None,
                                Some(root),
                                &mut buffer,
                                &mut report,
                            )?;
                        }
                        eprintln!("{object}: consistent recovery intent");
                        Ok(())
                    })();
                    if let Err(error) = result {
                        report.error(&object, &*error);
                    }
                }
            }
        }
        for (dir, partial) in [(self.blobs, false), (self.partial, true)] {
            let Some(dir) = dir else { continue };
            for entry in fs::read_dir(proc_path(dir))? {
                let entry = entry?;
                let filename = entry.file_name();
                let known = if let Some(name) = filename.to_str()
                    && let Some((file, revision)) = parse_name(name)
                {
                    lookup(self.pending.as_ref(), name)?.is_some()
                        || (!partial
                            && (lookup(self.retired.as_ref(), name)?.is_some()
                                || lookup(self.published.as_ref(), &file.to_string())?
                                    .and_then(|json| serde_json::from_str::<Record>(&json).ok())
                                    .is_some_and(|record| record.revision == revision)))
                } else {
                    false
                };
                if !known {
                    report.defect(
                        &format!(
                            "{} entry {filename:?}",
                            if partial { "partial" } else { "blob" }
                        ),
                        "unreferenced or unrecognized entry; retained",
                    );
                }
            }
        }
        Ok((report, canonical_keys))
    }

    fn check(
        &self,
        mut input: File,
        identity: Identity,
        size: Option<u64>,
        root: Option<&SecretKey>,
        buffer: &mut Zeroizing<Vec<u8>>,
        report: &mut Report,
    ) -> Result<()> {
        let Some(root) = root else {
            check_structure(input, identity, size)?;
            return Ok(());
        };
        let size = match size {
            Some(size) => size,
            None => check_structure(&mut input, identity, None)?,
        };
        let owner = Uuid::from_bytes(identity.owner).to_string();
        let (_, _, envelope) = user_record(
            &owner,
            self.users
                .get(owner.as_str())?
                .ok_or("Unknown owner")?
                .value(),
        )?;
        let user_key = open_user(
            root,
            &self.state.installation,
            self.state.generation,
            &identity.owner,
            &envelope,
        )?;
        let mut reader = Reader::open(input, identity, size, &user_key)?;
        drop(user_key);
        let name = blob_name(Uuid::from_bytes(identity.file), &identity.revision);
        for index in 0..size.div_ceil(BLOCK as u64) {
            match reader.read_block(index, buffer) {
                Ok(()) => {
                    buffer.as_mut_slice().zeroize();
                    report.blocks += 1;
                }
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    report.error(&name, &error);
                }
                Err(error) => {
                    report.error(&name, &error);
                    break;
                }
            }
        }
        Ok(())
    }

    fn journal_identity(
        &self,
        name: &str,
        owner: &str,
        upload: bool,
        canonical_keys: bool,
    ) -> Result<Identity> {
        let (file, revision) = parse_name(name).ok_or("Invalid journal revision name")?;
        if !canonical_keys {
            return Err("Published IDs are inconsistent; journal retained".into());
        }
        if let Some(previous) = lookup(self.published.as_ref(), &file.to_string())? {
            let previous: Record =
                serde_json::from_str(&previous).map_err(|_| "Invalid published metadata")?;
            if previous.revision == revision || previous.owner != owner {
                return Err("Journal conflicts with published revision or owner".into());
            }
        }
        let other = if upload { &self.retired } else { &self.pending };
        if lookup(other.as_ref(), name)?.is_some() {
            return Err("Revision appears in both operation journals".into());
        }
        self.identity(file, revision, owner)
    }

    fn check_journal_paths(&self, name: &str, identity: Identity, upload: bool) -> Result<Paths> {
        fn candidate(dir: Option<&File>, name: &str) -> Result<Option<(PathBuf, File)>> {
            let Some(dir) = dir else { return Ok(None) };
            let path = proc_path(dir).join(name);
            Ok(optional_open(&path, |path| private_file(path, false))?.map(|file| (path, file)))
        }
        let blob = candidate(self.blobs, name)?;
        let partial = candidate(self.partial, name)?;
        if partial.is_some() && (!upload || blob.is_some()) {
            return Err("Journal conflicts with an unexpected partial file".into());
        }
        let blob = blob
            .map(|(path, file)| {
                check_structure(file, identity, None)?;
                Ok::<_, io::Error>(path)
            })
            .transpose()?;
        let partial = partial
            .map(|(path, file)| {
                check_partial(file, identity)?;
                Ok::<_, io::Error>(path)
            })
            .transpose()?;
        Ok(Paths { blob, partial })
    }
}

fn verify_folders(
    folders: &HashMap<String, FolderMetadata>,
    accounts: &HashMap<String, String>,
    report: &mut Report,
) {
    for (id, folder) in folders {
        let object = format!("folder {id:?}");
        if !accounts.contains_key(&folder.owner_id) {
            report.defect(&object, "folder owner missing or invalid");
        }
        match &folder.parent_id {
            None if *id == root_folder_id(&folder.owner_id) && folder.name.is_empty() => {}
            None => report.defect(&object, "invalid folder root"),
            Some(_) if id.starts_with("root-") => {
                report.defect(&object, "root folder has a parent")
            }
            Some(parent) => match folders.get(parent) {
                None => report.defect(&object, "parent folder missing or invalid"),
                Some(parent) if parent.owner_id != folder.owner_id => {
                    report.defect(&object, "folder and parent owners differ");
                }
                Some(_) => {}
            },
        }
    }

    // An already traversed chain need not be followed again, even when it
    // leads to a corrupt parent or a cycle.
    let mut checked = HashSet::new();
    let mut visiting = HashSet::new();
    for start in folders.keys() {
        let mut next = Some(start.as_str());
        while let Some(id) = next {
            if checked.contains(id) {
                break;
            }
            if !visiting.insert(id) {
                report.defect(&format!("folder {id:?}"), "folder hierarchy cycle");
                break;
            }
            next = folders
                .get(id)
                .and_then(|folder| folder.parent_id.as_deref());
        }
        checked.extend(visiting.drain());
    }
}

fn journal_label(name: &str, upload: bool) -> String {
    format!("{} {name:?}", if upload { "upload" } else { "tombstone" })
}

struct Paths {
    blob: Option<PathBuf>,
    partial: Option<PathBuf>,
}

impl Files {
    pub(super) fn discard_partial(&self, name: &str, owner: &str) -> Result<()> {
        // The upload owns this reservation; the guard runs after its writer
        // closes. Recovery under the installation lock handles renamed blobs.
        let scan = Scan::new(&self.fixture.db, Some(&self.blobs), Some(&self.partial))?;
        if lookup(scan.pending.as_ref(), name)?.as_deref() != Some(owner) {
            return Err("Upload reservation no longer matches its owner".into());
        }
        let identity = scan.journal_identity(name, owner, true, true)?;
        let paths = scan.check_journal_paths(name, identity, true)?;
        if paths.blob.is_some() {
            return Err("Renamed upload requires offline recovery".into());
        }
        drop(scan);
        self.remove(paths, PENDING, name, |_| Ok(()))
    }

    fn remove(
        &self,
        paths: Paths,
        definition: TableDefinition<&str, &str>,
        name: &str,
        checkpoint: impl Fn(&str) -> io::Result<()>,
    ) -> Result<()> {
        for path in [paths.blob, paths.partial].into_iter().flatten() {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        checkpoint("unlink")?;
        // Sync even when both names were absent. Absence may follow a previous
        // interrupted attempt whose directory updates were never synced.
        self.blobs.sync_all()?;
        checkpoint("blob-sync")?;
        self.partial.sync_all()?;
        checkpoint("partial-sync")?;
        let mut tx = self.fixture.db.begin_write()?;
        tx.set_durability(Durability::Immediate)?;
        tx.open_table(definition)?.remove(name)?;
        checkpoint("pre-commit")?;
        tx.commit()?;
        checkpoint("post-commit")?;
        Ok(())
    }
    pub fn start(fixture: Fixture, experimental: bool) -> Result<(Self, Arc<Fixture>)> {
        // The caller transfers the sole Fixture, and HTTP admission has yet to
        // start. flock and Redb exclude every other process.
        let fixture = Arc::new(fixture);
        let mut files = Self::open_store(fixture.clone(), experimental)?;
        let mut report = files.reconcile(|_| Ok(()))?;
        if files.production {
            for account in files.accounts().list_users()? {
                if account.deletion_pending {
                    match files.finish_account_deletion(&account.id, || false, None) {
                        Ok(()) => report.recovered += 1,
                        Err(error) => {
                            report.io_errors += 1;
                            eprintln!("Pending account deletion {}: {error}", account.id);
                        }
                    }
                }
            }
        }
        if !experimental && crate::terminal_output::interactive() {
            let details = if report.defects == 0 && report.io_errors == 0 {
                "no structural errors".to_owned()
            } else {
                format!(
                    "{} structural defects, {} I/O errors",
                    report.defects, report.io_errors
                )
            };
            let recovered = if report.recovered > 0 {
                format!(", {} recovery entries processed", report.recovered)
            } else {
                String::new()
            };
            let level = if report.defects > 0 || report.io_errors > 0 {
                "FAIL"
            } else if report.recovered > 0 {
                "WARN"
            } else {
                " OK "
            };
            crate::terminal_output::status(
                level,
                &format!("{} files found, {details}{recovered}", report.published),
            );
        } else {
            eprintln!("{}", report.summary("startup structural scan"));
        }
        Ok((files, fixture))
    }

    pub(super) fn reconcile(
        &mut self,
        checkpoint: impl Fn(&str) -> io::Result<()>,
    ) -> Result<Report> {
        use std::ops::Bound::{Excluded, Unbounded};
        let (mut report, canonical_keys) =
            Scan::new(&self.fixture.db, Some(&self.blobs), Some(&self.partial))?
                .scan(None, false)?;
        for (definition, upload) in [(PENDING, true), (RETIRED, false)] {
            let mut cursor: Option<String> = None;
            loop {
                let batch = {
                    let tx = self.fixture.db.begin_read()?;
                    let table = tx.open_table(definition)?;
                    let after = cursor.as_deref().map_or(Unbounded, Excluded);
                    table
                        .range::<&str>((after, Unbounded))?
                        .take(64)
                        .map(|row| {
                            row.map(|(key, val)| (key.value().to_owned(), val.value().to_owned()))
                        })
                        .collect::<std::result::Result<Vec<_>, _>>()?
                };
                cursor = batch.last().map(|(name, _)| name.clone());
                if cursor.is_none() {
                    break;
                }
                for (name, owner) in batch {
                    report.journal += 1;
                    let result = (|| -> Result<()> {
                        let scan =
                            Scan::new(&self.fixture.db, Some(&self.blobs), Some(&self.partial))?;
                        let identity =
                            scan.journal_identity(&name, &owner, upload, canonical_keys)?;
                        let paths = scan.check_journal_paths(&name, identity, upload)?;
                        drop(scan);
                        self.remove(paths, definition, &name, &checkpoint)
                    })();
                    match result {
                        Ok(()) => report.recovered += 1,
                        Err(error) => report.error(&journal_label(&name, upload), &*error),
                    }
                }
            }
        }
        Ok(report)
    }

    pub(super) fn finish_delete(
        &self,
        name: &str,
        owner: &str,
        checkpoint: impl Fn(&str) -> io::Result<()>,
    ) -> Result<()> {
        let scan = Scan::new(&self.fixture.db, Some(&self.blobs), Some(&self.partial))?;
        let identity = scan.journal_identity(name, owner, false, true)?;
        let paths = scan.check_journal_paths(name, identity, false)?;
        drop(scan);
        self.remove(paths, RETIRED, name, checkpoint)
    }
}

impl Files {
    pub fn scrub(&self, key: &SecretKey, wait: impl FnMut(u64) -> bool) -> Result<()> {
        let Some(report) = self.scrub_pass(key, wait)? else {
            return Ok(());
        };
        if crate::terminal_output::interactive() {
            let has_errors = report.defects > 0 || report.io_errors > 0;
            let level = if has_errors { "FAIL" } else { " OK " };
            let suffix = if has_errors {
                format!(
                    ", {} defects, {} I/O errors",
                    report.defects, report.io_errors
                )
            } else {
                String::new()
            };
            crate::terminal_output::status(
                level,
                &format!(
                    "Integrity check: {} files, {} blocks verified{suffix}",
                    report.published, report.blocks
                ),
            );
            crate::terminal_output::separator();
        } else {
            eprintln!("{}", report.summary("background scrub"));
        }
        Ok(())
    }

    fn scrub_pass(
        &self,
        key: &SecretKey,
        mut wait: impl FnMut(u64) -> bool,
    ) -> Result<Option<Report>> {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut after: Option<String> = None;
        let mut buffer = Zeroizing::new(Vec::with_capacity(BLOCK));
        let mut report = Report::default();
        while wait(128) {
            let next = {
                let tx = self.fixture.db.begin_read()?;
                let table = tx.open_table(FILES)?;
                let bound = after.as_deref().map_or(Unbounded, Excluded);
                table
                    .range::<&str>((bound, Unbounded))?
                    .next()
                    .transpose()?
                    .map(|(id, row)| (id.value().to_owned(), row.value().to_owned()))
            };
            let Some((id, row)) = next else {
                return Ok(Some(report));
            };
            let mut name = format!("file {id:?}");
            let mut verified_blocks = 0;
            let record = serde_json::from_str::<Record>(&row);
            let result = (|| -> Result<bool> {
                let file = canonical_uuid(&id).ok_or("Invalid published file ID")?;
                let record = record.as_ref().map_err(|_| "Invalid published metadata")?;
                name = blob_name(file, &record.revision);
                let mut reader = self.open_revision(key, file, record)?;
                for index in 0..record.size.div_ceil(BLOCK as u64) {
                    let bytes = (record.size - index * BLOCK as u64).min(BLOCK as u64) + 16;
                    if !wait(bytes) {
                        return Ok(false);
                    }
                    reader.read_block(index, &mut buffer)?;
                    buffer.as_mut_slice().zeroize();
                    verified_blocks += 1;
                }
                Ok(true)
            })();
            if matches!(result, Ok(false)) {
                return Ok(None);
            }
            // The table lookup fixes the file ID. Only the blob identity and
            // extent affect whether the result still applies.
            let tx = self.fixture.db.begin_read()?;
            let table = tx.open_table(FILES)?;
            let still_published = table.get(id.as_str())?.is_some_and(|current| {
                match &record {
                    Ok(verified) => {
                        serde_json::from_str::<Record>(current.value()).is_ok_and(|current| {
                            current.revision == verified.revision
                                && current.owner == verified.owner
                                && current.size == verified.size
                        })
                    }
                    // A malformed row has no revision to compare. Report it
                    // if the same malformed entry is still present.
                    Err(_) => current.value() == row,
                }
            });
            if still_published {
                match result {
                    Ok(_) => {
                        report.published += 1;
                        report.blocks += verified_blocks;
                    }
                    Err(error) => report.error(&name, &*error),
                }
            }
            after = Some(id);
        }
        Ok(None)
    }
}

pub struct OfflineStore {
    db: redb::ReadOnlyDatabase,
    dir: File,
    _lock: InstallationLock,
}

impl OfflineStore {
    pub fn open(path: &Path) -> Result<Self> {
        let (dir, lock) = lock_fixture(path)?;
        let database = private_file(&proc_path(&dir).join(DB_FILE), false)?;
        let db =
            redb::ReadOnlyDatabase::open(proc_path(&database)).map_err(|error| match error {
                redb::DatabaseError::RepairAborted => {
                    "Redb requires recovery before read-only verification".into()
                }
                error => Box::<dyn Error>::from(error),
            })?;
        lock.check(State::load(&db)?)?;
        Ok(Self {
            db,
            dir,
            _lock: lock,
        })
    }

    pub fn unlock(&self, password: &[u8]) -> Result<Keyring> {
        let state = State::load(&self.db)?;
        let key_file = private_file(&proc_path(&self.dir).join(KEY_FILE), false)?;
        let ring = Keyring::open(&read_envelope(&key_file)?, password)?;
        if state.installation != ring.installation {
            return Err("Installation ID mismatch".into());
        }
        ring.key(state.generation)?;
        Ok(ring)
    }

    pub fn verify(&self, ring: &Keyring) -> Result<u8> {
        let dir = proc_path(&self.dir);
        let blobs = optional_open(&dir.join(BLOBS_DIR), private_directory)?;
        let partial = optional_open(&dir.join(PARTIAL_DIR), private_directory)?;
        let scan = Scan::new(&self.db, blobs.as_ref(), partial.as_ref())?;
        let (mut report, _) = scan.scan(Some(ring.key(scan.state.generation)?), true)?;
        scan.verify_metadata(&mut report)?;
        println!("{}", report.summary("full verification"));
        Ok(report.exit_code())
    }
}

#[cfg(test)]
mod tests;
