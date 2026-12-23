use super::*;
use crate::{
    domain::UserAccount,
    metadata::{authorize, commit},
    unlock::Mutation,
};
use rust_file_server::rfs2_file::{Identity, Reader, Writer};
use rust_file_server::rfs2_keys::{open_user, random};
use std::sync::Arc;
use uuid::Uuid;

pub(super) const BLOBS_DIR: &str = "rfs2-blobs";
pub(super) const PARTIAL_DIR: &str = "rfs2-partial";

pub(super) const FILES: TableDefinition<&str, &str> = TableDefinition::new("rfs2_files");
pub(super) const PENDING: TableDefinition<&str, &str> = TableDefinition::new("rfs2_uploads");
pub(super) const RETIRED: TableDefinition<&str, &str> = TableDefinition::new("rfs2_retired");

#[derive(serde::Serialize, serde::Deserialize)]
struct Record {
    owner: String,
    revision: [u8; 32],
    size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metadata: Option<FileDetails>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct FileDetails {
    pub filename: String,
    pub folder_id: String,
    pub created_at: u64,
    pub modified_at: u64,
}

pub type BrowseResult = (
    crate::domain::FolderMetadata,
    Vec<crate::domain::FolderMetadata>,
    Vec<serde_json::Value>,
);

pub struct Files {
    fixture: Arc<Fixture>,
    blobs: File,
    partial: File,
    production: bool,
}

pub struct Upload {
    file: String,
    revision: [u8; 32],
    previous: Option<String>,
    writer: Writer<File>,
    metadata: Option<FileDetails>,
    // Drop the writer before reclaiming its partial file.
    pending: PendingUpload,
}

struct PendingUpload {
    files: Arc<Files>,
    name: String,
    owner: String,
    armed: bool,
}

impl Drop for PendingUpload {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let cleanup = || {
            if let Err(error) = self.files.discard_partial(&self.name, &self.owner) {
                tracing::warn!(revision = %self.name, %error, "Upload cleanup deferred to recovery");
            }
        };
        if tokio::runtime::Handle::try_current().is_ok_and(|handle| {
            handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        }) {
            tokio::task::block_in_place(cleanup);
        } else {
            cleanup();
        }
    }
}

fn validate_details(
    tx: &WriteTransaction,
    files: &redb::Table<&str, &str>,
    id: &str,
    owner: &str,
    details: &FileDetails,
) -> Result<()> {
    if details.filename.is_empty()
        || details.filename.len() > 255
        || details.filename == "."
        || details.filename == ".."
        || details
            .filename
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
        || details.modified_at < details.created_at
    {
        return Err("Invalid file metadata".into());
    }
    let folders = tx.open_table(crate::metadata::FOLDERS)?;
    let mut next = details.folder_id.clone();
    let mut seen = std::collections::HashSet::new();
    loop {
        if !seen.insert(next.clone()) {
            return Err("Folder cycle".into());
        }
        let row = folders.get(next.as_str())?.ok_or("Folder missing")?;
        let folder: crate::domain::FolderMetadata = serde_json::from_str(row.value())?;
        if folder.id != next || folder.owner_id != owner {
            return Err("Invalid folder owner".into());
        }
        match folder.parent_id {
            Some(parent) => next = parent,
            None if next == crate::metadata::root_folder_id(owner) => break,
            None => return Err("Invalid folder root".into()),
        }
    }
    for row in files.iter()? {
        let (key, value) = row?;
        if key.value() == id {
            continue;
        }
        let record: Record = serde_json::from_str(value.value())?;
        if record.owner == owner
            && record.metadata.as_ref().is_some_and(|other| {
                other.folder_id == details.folder_id && other.filename == details.filename
            })
        {
            return Err("File name already exists".into());
        }
    }
    Ok(())
}

fn require_active(tx: &WriteTransaction, owner: &str) -> Result<()> {
    let users = tx.open_table(USERS)?;
    let row = users.get(owner)?.ok_or("Unknown account")?;
    let account: UserAccount = serde_json::from_str(row.value())?;
    if !account.active || account.deletion_pending {
        return Err("Account is inactive".into());
    }
    Ok(())
}

fn pending_account(
    users: &impl ReadableTable<&'static str, &'static str>,
    owner: &str,
) -> Result<UserAccount> {
    let row = users.get(owner)?.ok_or("Account missing")?;
    let user: UserAccount = serde_json::from_str(row.value())?;
    if user.id != owner {
        return Err("Account ID mismatch during deletion".into());
    }
    if user.active && user.deletion_pending {
        return Err("Contradictory account state: active and pending deletion".into());
    }
    if user.active || !user.deletion_pending {
        return Err("Account is not pending deletion".into());
    }
    Ok(user)
}

enum DeletionScope {
    File,
    PendingAccount,
}

impl Files {
    pub fn edit_files(
        &self,
        owner: &str,
        ids: &[Uuid],
        folder: Option<&str>,
        filename: Option<&str>,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<()> {
        let tx = self.fixture.db.begin_write()?;
        authorize(&tx, mutation)?;
        {
            let mut files = tx.open_table(FILES)?;
            for id in ids {
                let id = id.to_string();
                let mut record: Record = {
                    let row = files.get(id.as_str())?.ok_or("File missing")?;
                    serde_json::from_str(row.value())?
                };
                if record.owner != owner {
                    return Err("File missing".into());
                }
                let now = crate::metadata::now_secs();
                let mut details = record.metadata.take().unwrap_or_else(|| FileDetails {
                    filename: id.clone(),
                    folder_id: crate::metadata::root_folder_id(owner),
                    created_at: 0,
                    modified_at: now,
                });
                if let Some(folder) = folder {
                    details.folder_id = folder.to_owned();
                }
                if let Some(filename) = filename {
                    details.filename = filename.to_owned();
                }
                details.modified_at = now.max(details.modified_at);
                validate_details(&tx, &files, &id, owner, &details)?;
                record.metadata = Some(details);
                files.insert(id.as_str(), serde_json::to_string(&record)?.as_str())?;
            }
        }
        commit(tx, mutation)?;
        Ok(())
    }

    pub fn create_account(
        &self,
        root: &SecretKey,
        username: String,
        password_hash: String,
        role: crate::domain::UserRole,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<UserAccount> {
        let state = State::load(&self.fixture.db)?;
        let id = Uuid::new_v4();
        let envelope = rust_file_server::rfs2_keys::wrap_user_active(
            root,
            &state.installation,
            state.generation,
            id.as_bytes(),
            &SecretKey::generate()?,
        )?;
        let user = UserAccount {
            id: id.to_string(),
            username,
            password_hash,
            role,
            active: true,
            deletion_pending: false,
            auth_version: 1,
            password_change_required: true,
            encrypted_data_key: STANDARD.encode(envelope),
        };
        self.accounts().create_user(&user, mutation)?;
        Ok(user)
    }

    pub fn account_usage(&self) -> Result<std::collections::HashMap<String, (u64, u64)>> {
        let mut usage = std::collections::HashMap::<String, (u64, u64)>::new();
        let tx = self.fixture.db.begin_read()?;
        for row in tx.open_table(FILES)?.iter()? {
            let (_, row) = row?;
            let file: Record = serde_json::from_str(row.value())?;
            let (count, size) = usage.entry(file.owner).or_default();
            *count += 1;
            *size = size.saturating_add(file.size);
        }
        Ok(usage)
    }

    pub(crate) fn finish_account_deletion(
        &self,
        owner: &str,
        cancelled: impl Fn() -> bool,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<()> {
        let tx = self.fixture.db.begin_read()?;
        pending_account(&tx.open_table(USERS)?, owner)?;
        let mut ids = Vec::new();
        for row in tx.open_table(FILES)?.iter()? {
            let (id, row) = row?;
            if serde_json::from_str::<Record>(row.value())?.owner == owner {
                ids.push(Uuid::parse_str(id.value())?);
            }
        }
        drop(tx);
        for id in ids {
            self.delete_with(
                owner,
                id,
                &cancelled,
                |_| Ok(()),
                mutation,
                DeletionScope::PendingAccount,
            )?;
        }
        let tx = self.fixture.db.begin_write()?;
        authorize(&tx, mutation)?;
        for table in [PENDING, RETIRED] {
            for row in tx.open_table(table)?.iter()? {
                if row?.1.value() == owner {
                    return Err("Account deletion awaits journal recovery".into());
                }
            }
        }
        if cancelled() {
            return Err("Account deletion cancelled".into());
        }
        {
            let mut users = tx.open_table(USERS)?;
            let user = pending_account(&users, owner)?;
            let mut folders = tx.open_table(crate::metadata::FOLDERS)?;
            let mut ids = Vec::new();
            for row in folders.iter()? {
                let (id, row) = row?;
                if serde_json::from_str::<crate::domain::FolderMetadata>(row.value())?.owner_id
                    == owner
                {
                    ids.push(id.value().to_owned());
                }
            }
            for id in ids {
                folders.remove(id.as_str())?;
            }
            tx.open_table(crate::metadata::USERNAMES)?
                .remove(user.username.as_str())?;
            users.remove(owner)?;
        }
        commit(tx, mutation)?;
        Ok(())
    }

    pub fn storage_usage(&self) -> io::Result<(u64, u64, u64)> {
        let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(self.blobs.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let stats = unsafe { stats.assume_init() };
        Ok((
            stats.f_blocks.saturating_mul(stats.f_frsize),
            stats
                .f_blocks
                .saturating_sub(stats.f_bfree)
                .saturating_mul(stats.f_frsize),
            stats.f_bavail.saturating_mul(stats.f_frsize),
        ))
    }

    pub fn accounts(&self) -> crate::metadata::MetadataStore<'_> {
        self.fixture.accounts()
    }
    pub fn browse(&self, owner: &str, folder_id: Option<&str>) -> Result<Option<BrowseResult>> {
        let tx = self.fixture.db.begin_read()?;
        let folders = tx.open_table(crate::metadata::FOLDERS)?;
        let id = folder_id
            .map(str::to_owned)
            .unwrap_or_else(|| crate::metadata::root_folder_id(owner));
        let Some(row) = folders.get(id.as_str())? else {
            return Ok(None);
        };
        let current: crate::domain::FolderMetadata = serde_json::from_str(row.value())?;
        if current.id != id || current.owner_id != owner {
            return Ok(None);
        }
        let mut next = current.clone();
        let mut seen = std::collections::HashSet::new();
        loop {
            if next.owner_id != owner || !seen.insert(next.id.clone()) {
                return Ok(None);
            }
            match &next.parent_id {
                Some(parent) => {
                    let Some(row) = folders.get(parent.as_str())? else {
                        return Ok(None);
                    };
                    let node: crate::domain::FolderMetadata = serde_json::from_str(row.value())?;
                    if node.id != *parent {
                        return Ok(None);
                    }
                    next = node;
                }
                None if next.id == crate::metadata::root_folder_id(owner) => break,
                None => return Ok(None),
            }
        }
        let mut children = Vec::new();
        for row in folders.iter()? {
            let (key, row) = row?;
            let child: crate::domain::FolderMetadata = serde_json::from_str(row.value())?;
            if child.owner_id == owner
                && child.parent_id.as_deref() == Some(id.as_str())
                && child.id == key.value()
            {
                children.push(child);
            }
        }
        children.sort_by_cached_key(|folder| (folder.name.to_lowercase(), folder.id.clone()));
        let mut entries = Vec::new();
        for row in tx.open_table(FILES)?.iter()? {
            let (key, row) = row?;
            let record: Record = serde_json::from_str(row.value())?;
            if record.owner != owner {
                continue;
            }
            let root = crate::metadata::root_folder_id(owner);
            let details = record.metadata.unwrap_or_else(|| FileDetails {
                filename: key.value().to_owned(),
                folder_id: root,
                created_at: 0,
                modified_at: 0,
            });
            if details.folder_id == id {
                entries.push(serde_json::json!({"id":key.value(), "filename":details.filename, "size":record.size, "created_at":details.created_at, "modified_at":details.modified_at, "owner_id":owner, "folder_id":id}));
            }
        }
        Ok(Some((current, children, entries)))
    }
    pub fn delete_tree(
        &self,
        owner: &str,
        id: &str,
        cancelled: impl Fn() -> bool,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<bool> {
        let mut tx = self.fixture.db.begin_write()?;
        authorize(&tx, mutation)?;
        tx.set_durability(Durability::Immediate)?;
        let mut retired = Vec::new();
        {
            let mut folders = tx.open_table(crate::metadata::FOLDERS)?;
            let folder: crate::domain::FolderMetadata = match folders.get(id)? {
                Some(row) => serde_json::from_str(row.value())?,
                None => return Ok(false),
            };
            if folder.owner_id != owner || folder.id != id {
                return Ok(false);
            }
            if folder.parent_id.is_none() || id == crate::metadata::root_folder_id(owner) {
                return Err("Root folder cannot be deleted".into());
            }
            let mut children =
                std::collections::HashMap::<String, Vec<crate::domain::FolderMetadata>>::new();
            for row in folders.iter()? {
                let (key, row) = row?;
                let child: crate::domain::FolderMetadata = serde_json::from_str(row.value())?;
                if child.id != key.value() {
                    return Err("Invalid folder identity".into());
                }
                if let Some(parent) = &child.parent_id {
                    children.entry(parent.clone()).or_default().push(child);
                }
            }
            let mut subtree = std::collections::HashSet::new();
            let mut next = vec![folder];
            while let Some(node) = next.pop() {
                if node.owner_id != owner || !subtree.insert(node.id.clone()) {
                    return Err("Invalid folder tree".into());
                }
                next.extend(children.remove(&node.id).unwrap_or_default());
            }
            let mut files = tx.open_table(FILES)?;
            for row in files.iter()? {
                let (key, row) = row?;
                let record: Record = serde_json::from_str(row.value())?;
                if record
                    .metadata
                    .is_some_and(|metadata| subtree.contains(&metadata.folder_id))
                {
                    if record.owner != owner {
                        return Err("Invalid file owner".into());
                    }
                    let name = blob_name(Uuid::parse_str(key.value())?, &record.revision);
                    retired.push((key.value().to_owned(), name));
                }
            }
            let pending = tx.open_table(PENDING)?;
            let mut journal = tx.open_table(RETIRED)?;
            for (id, name) in &retired {
                if pending.get(name.as_str())?.is_some()
                    || journal.insert(name.as_str(), owner)?.is_some()
                {
                    return Err("Deletion conflicts with an existing journal record".into());
                }
                files.remove(id.as_str())?;
            }
            for id in subtree {
                folders.remove(id.as_str())?;
            }
        }
        if cancelled() {
            return Err("Deletion cancelled".into());
        }
        commit(tx, mutation)?;
        for (_, name) in retired {
            self.finish_delete(&name, owner, |_| Ok(()))?;
        }
        Ok(true)
    }
    #[allow(dead_code)]
    pub fn delete_empty_folder(
        &self,
        owner: &str,
        id: &str,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<bool> {
        let tx = self.fixture.db.begin_write()?;
        authorize(&tx, mutation)?;
        {
            let mut folders = tx.open_table(crate::metadata::FOLDERS)?;
            let folder: crate::domain::FolderMetadata = match folders.get(id)? {
                Some(row) => serde_json::from_str(row.value())?,
                None => return Ok(false),
            };
            if folder.id != id || folder.owner_id != owner {
                return Ok(false);
            }
            if folder.parent_id.is_none() || id == crate::metadata::root_folder_id(owner) {
                return Err("Root folder cannot be deleted".into());
            }
            for row in folders.iter()? {
                let (_, row) = row?;
                let child: crate::domain::FolderMetadata = serde_json::from_str(row.value())?;
                if child.parent_id.as_deref() == Some(id) {
                    return Err("Folder is not empty".into());
                }
            }
            for row in tx.open_table(FILES)?.iter()? {
                let (_, row) = row?;
                let file: Record = serde_json::from_str(row.value())?;
                if file
                    .metadata
                    .as_ref()
                    .is_some_and(|metadata| metadata.folder_id == id)
                {
                    return Err("Folder is not empty".into());
                }
            }
            folders.remove(id)?;
        }
        commit(tx, mutation)?;
        Ok(true)
    }
    #[allow(dead_code)]
    pub fn file_details(&self, owner: &str, id: Uuid) -> Result<Option<FileDetails>> {
        let tx = self.fixture.db.begin_read()?;
        let files = tx.open_table(FILES)?;
        let id = id.to_string();
        let Some(row) = files.get(id.as_str())? else {
            return Ok(None);
        };
        let record: Record = serde_json::from_str(row.value())?;
        Ok((record.owner == owner).then_some(record.metadata).flatten())
    }
    #[allow(dead_code)]
    pub fn update_details(&self, owner: &str, id: Uuid, details: FileDetails) -> Result<()> {
        let tx = self.fixture.db.begin_write()?;
        {
            let mut files = tx.open_table(FILES)?;
            let id = id.to_string();
            let mut record: Record = {
                let row = files.get(id.as_str())?.ok_or("File missing")?;
                serde_json::from_str(row.value())?
            };
            if record.owner != owner {
                return Err("File missing".into());
            }
            if let Some(old) = &record.metadata
                && old.created_at != details.created_at
            {
                return Err("Creation time cannot change".into());
            }
            validate_details(&tx, &files, &id, owner, &details)?;
            record.metadata = Some(details);
            files.insert(id.as_str(), serde_json::to_string(&record)?.as_str())?;
        }
        tx.commit()?;
        Ok(())
    }
    fn open_store(fixture: Arc<Fixture>, experimental: bool) -> Result<Self> {
        let production = State::load(&fixture.db)?.production;
        if experimental && production {
            return Err("Experimental server requires a test fixture".into());
        }
        let root = proc_path(&fixture.dir);
        let directory = |name| -> Result<File> {
            let path = root.join(name);
            if !experimental {
                return private_directory(&path);
            }
            match new_directory(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
            private_directory(&path)
        };
        let blobs = directory(BLOBS_DIR)?;
        let partial = directory(PARTIAL_DIR)?;
        if blobs.metadata()?.dev() != partial.metadata()?.dev() {
            return Err("RFS2 directories must reside on the same filesystem".into());
        }
        if experimental {
            // An earlier start can stop after mkdir and before syncing the parent.
            // Ensure both directory entries are durable before admitting writers.
            fixture.dir.sync_all()?;
            let mut tx = fixture.db.begin_write()?;
            tx.set_durability(Durability::Immediate)?;
            tx.open_table(FILES)?;
            tx.open_table(PENDING)?;
            tx.open_table(RETIRED)?;
            tx.commit()?;
        } else {
            let tx = fixture.db.begin_read()?;
            tx.open_table(FILES)?;
            tx.open_table(PENDING)?;
            tx.open_table(RETIRED)?;
        }
        Ok(Self {
            production,
            fixture,
            blobs,
            partial,
        })
    }

    #[cfg(test)]
    fn open(fixture: Arc<Fixture>) -> Result<Self> {
        Self::open_store(fixture, true)
    }

    fn users(&self) -> Result<redb::ReadTransaction> {
        Ok(self.fixture.db.begin_read()?)
    }

    pub fn login(&self, username: &str, password: &str) -> Result<Option<UserAccount>> {
        for row in self.users()?.open_table(USERS)?.iter()? {
            let (_, entry) = row?;
            let user: UserAccount =
                serde_json::from_str(entry.value()).map_err(|_| "Invalid fixture account")?;
            if user.username == username
                && user.active
                && !user.deletion_pending
                && (self.production || user.role == crate::domain::UserRole::User)
            {
                return Ok(crate::auth::verify_password(password, &user).then_some(user));
            }
        }
        Ok(None)
    }

    pub fn change_password(
        &self,
        id: &str,
        expected_version: u64,
        hash: &str,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<UserAccount> {
        let tx = self.fixture.db.begin_write()?;
        authorize(&tx, mutation)?;
        let updated = {
            let mut users = tx.open_table(USERS)?;
            let value = users.get(id)?.ok_or("Account missing")?;
            let mut user: UserAccount = serde_json::from_str(value.value())?;
            drop(value);
            if !user.active || user.deletion_pending || user.auth_version != expected_version {
                return Err("Account changed".into());
            }
            user.password_hash = hash.to_owned();
            user.password_change_required = false;
            user.auth_version = user
                .auth_version
                .checked_add(1)
                .ok_or("Session version exhausted")?;
            users.insert(id, serde_json::to_string(&user)?.as_str())?;
            user
        };
        commit(tx, mutation)?;
        Ok(updated)
    }

    fn context(
        &self,
        root: &SecretKey,
        owner: &str,
        file: Uuid,
        revision: [u8; 32],
    ) -> Result<(Identity, SecretKey)> {
        let state = State::load(&self.fixture.db)?;
        let tx = self.users()?;
        let users = tx.open_table(USERS)?;
        let value = users.get(owner)?.ok_or("Unknown user")?;
        let (owner, _, envelope) = user_record(owner, value.value())?;
        let key = open_user(
            root,
            &state.installation,
            state.generation,
            &owner,
            &envelope,
        )?;
        Ok((
            Identity {
                installation: state.installation,
                file: *file.as_bytes(),
                owner,
                revision,
            },
            key,
        ))
    }

    pub fn begin_upload(
        self: &Arc<Self>,
        root: &SecretKey,
        owner: &str,
        file: Uuid,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<Upload> {
        let mut revision = [0; 32];
        random(&mut revision)?;
        let name = blob_name(file, &revision);
        let file_id = file.to_string();
        for dir in [&self.blobs, &self.partial] {
            match proc_path(dir).join(&name).symlink_metadata() {
                Ok(_) => return Err("File revision collision".into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let mut tx = self.fixture.db.begin_write()?;
        authorize(&tx, mutation)?;
        tx.set_durability(Durability::Immediate)?;
        if self.production {
            require_active(&tx, owner)?;
        }
        let previous = tx
            .open_table(FILES)?
            .get(file_id.as_str())?
            .map(|v| v.value().to_owned());
        if let Some(json) = &previous {
            let old: Record = serde_json::from_str(json)?;
            if old.owner != owner {
                return Err("File belongs to another user".into());
            }
            if old.revision == revision {
                return Err("File revision collision".into());
            }
        }
        if tx.open_table(RETIRED)?.get(name.as_str())?.is_some()
            || tx
                .open_table(PENDING)?
                .insert(name.as_str(), owner)?
                .is_some()
        {
            return Err("File revision collision".into());
        }
        commit(tx, mutation)?;
        let mut pending = PendingUpload {
            files: self.clone(),
            name,
            owner: owner.into(),
            armed: false,
        };
        let (identity, key) = self.context(root, owner, file, revision)?;
        let output = create_file(&proc_path(&self.partial).join(&pending.name))?;
        pending.armed = true;
        let writer = Writer::new(output, identity, &key)?;
        Ok(Upload {
            file: file_id,
            revision,
            previous,
            writer,
            metadata: None,
            pending,
        })
    }

    pub fn open_file(
        &self,
        root: &SecretKey,
        owner: &str,
        file: Uuid,
    ) -> Result<Option<(Reader<File>, u64)>> {
        let id = file.to_string();
        let record = || -> Result<Option<Record>> {
            let tx = self.fixture.db.begin_read()?;
            let table = tx.open_table(FILES)?;
            table
                .get(id.as_str())?
                .map(|row| serde_json::from_str(row.value()).map_err(Into::into))
                .transpose()
        };
        let mut current = record()?;
        while let Some(expected) = current.filter(|row| row.owner == owner) {
            match self.open_revision(root, file, &expected) {
                Ok(reader) => return Ok(Some((reader, expected.size))),
                Err(error) if integrity::missing(&*error) => {
                    // A reader with an open descriptor can finish after unlink.
                    // If deletion won the race to open, resolve the current row.
                    current = record()?;
                    if current
                        .as_ref()
                        .is_some_and(|row| row.revision == expected.revision)
                    {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    fn open_revision(&self, root: &SecretKey, file: Uuid, record: &Record) -> Result<Reader<File>> {
        let input = private_file(
            &proc_path(&self.blobs).join(blob_name(file, &record.revision)),
            false,
        )?;
        let (identity, key) = self.context(root, &record.owner, file, record.revision)?;
        Ok(Reader::open(input, identity, record.size, &key)?)
    }

    pub fn delete(
        &self,
        owner: &str,
        file: Uuid,
        cancelled: impl Fn() -> bool,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<bool> {
        self.delete_with(
            owner,
            file,
            cancelled,
            |_| Ok(()),
            mutation,
            DeletionScope::File,
        )
    }

    fn delete_with(
        &self,
        owner: &str,
        file: Uuid,
        cancelled: impl Fn() -> bool,
        checkpoint: impl Fn(&str) -> io::Result<()>,
        mutation: Option<&Mutation<'_>>,
        scope: DeletionScope,
    ) -> Result<bool> {
        let mut tx = self.fixture.db.begin_write()?;
        authorize(&tx, mutation)?;
        tx.set_durability(Durability::Immediate)?;
        if matches!(scope, DeletionScope::PendingAccount) {
            pending_account(&tx.open_table(USERS)?, owner)?;
        }
        let name = {
            let mut files = tx.open_table(FILES)?;
            let id = file.to_string();
            let Some(row) = files.get(id.as_str())? else {
                return Ok(false);
            };
            let record: Record = serde_json::from_str(row.value())?;
            drop(row);
            if record.owner != owner {
                return Ok(false);
            }
            if cancelled() {
                return Err("Deletion cancelled".into());
            }
            let name = blob_name(file, &record.revision);
            if tx.open_table(PENDING)?.get(name.as_str())?.is_some()
                || tx
                    .open_table(RETIRED)?
                    .insert(name.as_str(), owner)?
                    .is_some()
            {
                return Err("Deletion conflicts with an existing journal record".into());
            }
            files.remove(id.as_str())?;
            name
        };
        commit(tx, mutation)?;
        checkpoint("tombstone")?;
        self.finish_delete(&name, owner, checkpoint)?;
        Ok(true)
    }
}

fn blob_name(file: Uuid, revision: &[u8; 32]) -> String {
    format!("{file}-{}", hex::encode(revision))
}

impl Upload {
    #[cfg(test)]
    fn leave_for_recovery(mut self) {
        self.pending.armed = false;
    }

    #[allow(dead_code)]
    pub fn set_details(&mut self, details: FileDetails) {
        self.metadata = Some(details);
    }
    pub fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.writer.push(bytes)
    }
    pub fn finish(
        self,
        cancelled: impl Fn() -> bool,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<u64> {
        self.commit(cancelled, |_| Ok(()), mutation)
    }

    pub(crate) fn commit(
        mut self,
        cancelled: impl Fn() -> bool,
        checkpoint: impl Fn(&str) -> io::Result<()>,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<u64> {
        let (output, size) = self.writer.finish()?;
        checkpoint("finished")?;
        output.sync_all()?;
        checkpoint("file-sync")?;
        if cancelled() {
            return Err("Upload cancelled".into());
        }
        let pending = &mut self.pending;
        rename_new(
            &proc_path(&pending.files.partial).join(&pending.name),
            &proc_path(&pending.files.blobs).join(&pending.name),
        )?;
        // A renamed blob can have an uncertain publication outcome. Only
        // offline recovery evaluates that journal against durable metadata.
        pending.armed = false;
        checkpoint("rename")?;
        pending.files.blobs.sync_all()?;
        pending.files.partial.sync_all()?;
        checkpoint("dir-sync")?;
        let mut tx = pending.files.fixture.db.begin_write()?;
        authorize(&tx, mutation)?;
        tx.set_durability(Durability::Immediate)?;
        if pending.files.production {
            require_active(&tx, &pending.owner)?;
        }
        {
            let mut files = tx.open_table(FILES)?;
            if files.get(self.file.as_str())?.map(|v| v.value().to_owned()) != self.previous {
                return Err("File changed during upload".into());
            }
            if cancelled() {
                return Err("Upload cancelled".into());
            }
            if tx
                .open_table(PENDING)?
                .get(pending.name.as_str())?
                .as_ref()
                .map(|v| v.value())
                != Some(pending.owner.as_str())
            {
                return Err("Upload reservation changed".into());
            }
            let previous_record: Option<Record> = self
                .previous
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?;
            let metadata = self
                .metadata
                .or_else(|| previous_record.as_ref().and_then(|r| r.metadata.clone()));
            if let Some(details) = &metadata {
                if previous_record
                    .as_ref()
                    .and_then(|r| r.metadata.as_ref())
                    .is_some_and(|old| old.created_at != details.created_at)
                {
                    return Err("Creation time cannot change".into());
                }
                validate_details(&tx, &files, &self.file, &pending.owner, details)?;
            }
            let record = serde_json::to_string(&Record {
                owner: pending.owner.clone(),
                revision: self.revision,
                size,
                metadata,
            })?;
            files.insert(self.file.as_str(), record.as_str())?;
            tx.open_table(PENDING)?.remove(pending.name.as_str())?;
            if let Some(previous) = self.previous {
                let previous: Record = serde_json::from_str(&previous)?;
                let old = blob_name(Uuid::parse_str(&self.file)?, &previous.revision);
                if tx
                    .open_table(RETIRED)?
                    .insert(old.as_str(), pending.owner.as_str())?
                    .is_some()
                {
                    return Err("Previous revision already retired".into());
                }
            }
        }
        checkpoint("pre-commit")?;
        commit(tx, mutation)?;
        checkpoint("post-commit")?;
        Ok(size)
    }
}

mod integrity;
pub use integrity::OfflineStore;

#[cfg(test)]
mod tests;
