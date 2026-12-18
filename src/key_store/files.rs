use super::*;
use crate::domain::UserAccount;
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
}

pub struct Files {
    fixture: Arc<Fixture>,
    blobs: File,
    partial: File,
    production: bool,
}

pub struct Upload {
    files: Arc<Files>,
    file: String,
    name: String,
    owner: String,
    revision: [u8; 32],
    previous: Option<String>,
    writer: Writer<File>,
}

impl Files {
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
                && !user.password_change_required
                && (self.production || user.role == crate::domain::UserRole::User)
            {
                return Ok(crate::auth::verify_password(password, &user).then_some(user));
            }
        }
        Ok(None)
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
        tx.set_durability(Durability::Immediate)?;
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
        tx.commit()?;
        let (identity, key) = self.context(root, owner, file, revision)?;
        let output = create_file(&proc_path(&self.partial).join(&name))?;
        let writer = Writer::new(output, identity, &key)?;
        Ok(Upload {
            files: self.clone(),
            file: file_id,
            name,
            owner: owner.into(),
            revision,
            previous,
            writer,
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

    pub fn delete(&self, owner: &str, file: Uuid, cancelled: impl Fn() -> bool) -> Result<bool> {
        self.delete_with(owner, file, cancelled, |_| Ok(()))
    }

    fn delete_with(
        &self,
        owner: &str,
        file: Uuid,
        cancelled: impl Fn() -> bool,
        checkpoint: impl Fn(&str) -> io::Result<()>,
    ) -> Result<bool> {
        let mut tx = self.fixture.db.begin_write()?;
        tx.set_durability(Durability::Immediate)?;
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
        tx.commit()?;
        checkpoint("tombstone")?;
        self.finish_delete(&name, owner, checkpoint)?;
        Ok(true)
    }
}

fn blob_name(file: Uuid, revision: &[u8; 32]) -> String {
    format!("{file}-{}", hex::encode(revision))
}

impl Upload {
    pub fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.writer.push(bytes)
    }
    pub fn finish(self, cancelled: impl Fn() -> bool) -> Result<u64> {
        self.commit(cancelled, |_| Ok(()))
    }

    fn commit(
        self,
        cancelled: impl Fn() -> bool,
        checkpoint: impl Fn(&str) -> io::Result<()>,
    ) -> Result<u64> {
        let (output, size) = self.writer.finish()?;
        checkpoint("finished")?;
        output.sync_all()?;
        checkpoint("file-sync")?;
        if cancelled() {
            return Err("Upload cancelled".into());
        }
        rename_new(
            &proc_path(&self.files.partial).join(&self.name),
            &proc_path(&self.files.blobs).join(&self.name),
        )?;
        checkpoint("rename")?;
        self.files.blobs.sync_all()?;
        self.files.partial.sync_all()?;
        checkpoint("dir-sync")?;
        let mut tx = self.files.fixture.db.begin_write()?;
        tx.set_durability(Durability::Immediate)?;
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
                .get(self.name.as_str())?
                .as_ref()
                .map(|v| v.value())
                != Some(self.owner.as_str())
            {
                return Err("Upload reservation changed".into());
            }
            let record = serde_json::to_string(&Record {
                owner: self.owner.clone(),
                revision: self.revision,
                size,
            })?;
            files.insert(self.file.as_str(), record.as_str())?;
            tx.open_table(PENDING)?.remove(self.name.as_str())?;
            if let Some(previous) = self.previous {
                let previous: Record = serde_json::from_str(&previous)?;
                let old = blob_name(Uuid::parse_str(&self.file)?, &previous.revision);
                if tx
                    .open_table(RETIRED)?
                    .insert(old.as_str(), self.owner.as_str())?
                    .is_some()
                {
                    return Err("Previous revision already retired".into());
                }
            }
        }
        checkpoint("pre-commit")?;
        tx.commit()?;
        checkpoint("post-commit")?;
        Ok(size)
    }
}

mod integrity;
pub use integrity::OfflineStore;

#[cfg(test)]
mod tests;
