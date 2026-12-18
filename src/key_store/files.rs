use super::*;
use crate::domain::UserAccount;
use rust_file_server::rfs2_file::{Identity, Reader, Writer};
use rust_file_server::rfs2_keys::{open_user, random};
use std::sync::Arc;
use uuid::Uuid;

const FILES: TableDefinition<&str, &str> = TableDefinition::new("rfs2_files");
const PENDING: TableDefinition<&str, &str> = TableDefinition::new("rfs2_uploads");
const RETIRED: TableDefinition<&str, &str> = TableDefinition::new("rfs2_retired");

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
    pub fn open(fixture: Arc<Fixture>) -> Result<Self> {
        let root = proc_path(&fixture.dir);
        let directory = |name| -> Result<File> {
            let path = root.join(name);
            match new_directory(&path) {
                Ok(()) => fixture.dir.sync_all()?,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
            private_directory(&path)
        };
        let blobs = directory("rfs2-blobs")?;
        let partial = directory("rfs2-partial")?;
        if blobs.metadata()?.dev() != partial.metadata()?.dev() {
            return Err("RFS2 directories must reside on the same filesystem".into());
        }
        let tx = fixture.db.begin_write()?;
        tx.open_table(FILES)?;
        tx.open_table(PENDING)?;
        tx.open_table(RETIRED)?;
        tx.commit()?;
        Ok(Self {
            fixture,
            blobs,
            partial,
        })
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
                && user.role == crate::domain::UserRole::User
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
        let tx = self.fixture.db.begin_write()?;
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
        if proc_path(&self.blobs)
            .join(&name)
            .symlink_metadata()
            .is_ok()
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
        let tx = self.fixture.db.begin_read()?;
        let table = tx.open_table(FILES)?;
        let Some(record) = table.get(file.to_string().as_str())? else {
            return Ok(None);
        };
        let record: Record = serde_json::from_str(record.value())?;
        if record.owner != owner {
            return Ok(None);
        }
        let input = private_file(
            &proc_path(&self.blobs).join(blob_name(file, &record.revision)),
            false,
        )?;
        let (identity, key) = self.context(root, owner, file, record.revision)?;
        Ok(Some((
            Reader::open(input, identity, record.size, &key)?,
            record.size,
        )))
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
        let tx = self.files.fixture.db.begin_write()?;
        {
            let mut files = tx.open_table(FILES)?;
            if files.get(self.file.as_str())?.map(|v| v.value().to_owned()) != self.previous {
                return Err("File changed during upload".into());
            }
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
                tx.open_table(RETIRED)?
                    .insert(old.as_str(), self.owner.as_str())?;
            }
        }
        checkpoint("pre-commit")?;
        tx.commit()?;
        checkpoint("post-commit")?;
        Ok(size)
    }
}

#[cfg(test)]
mod tests;
