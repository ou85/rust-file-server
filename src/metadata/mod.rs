use crate::{
    domain::{FolderMetadata, UserAccount},
    unlock::{Mutation, MutationDenied},
};
use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    WriteTransaction,
};

const USERS: TableDefinition<&str, &str> = TableDefinition::new("users");
pub(crate) const USERNAMES: TableDefinition<&str, &str> = TableDefinition::new("usernames");
pub(crate) const FOLDERS: TableDefinition<&str, &str> = TableDefinition::new("folders");

pub(crate) fn authorize(
    tx: &WriteTransaction,
    mutation: Option<&Mutation<'_>>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(mutation) = mutation {
        mutation.check_session()?;
        let session = mutation.session;
        let users = tx.open_table(USERS)?;
        let row = users
            .get(session.user_id.as_str())?
            .ok_or(MutationDenied::Revoked)?;
        let account: UserAccount = serde_json::from_str(row.value())?;
        if !account.active
            || account.deletion_pending
            || account.role != session.role
            || account.auth_version != session.auth_version
            || account.password_change_required != session.password_change_required
        {
            return Err(MutationDenied::Revoked.into());
        }
    }
    Ok(())
}

pub(crate) fn commit(
    tx: WriteTransaction,
    mutation: Option<&Mutation<'_>>,
) -> Result<(), Box<dyn std::error::Error>> {
    match mutation {
        Some(mutation) => mutation.commit(tx),
        None => Ok(tx.commit()?),
    }
}

pub struct MetadataStore<'a> {
    db: &'a Database,
}

#[allow(
    dead_code,
    reason = "Retained account and folder metadata operations for GUI integration"
)]
impl<'a> MetadataStore<'a> {
    pub fn new(db: &'a Database) -> Self {
        Self { db }
    }

    pub fn user_count(&self) -> Result<usize, Box<dyn std::error::Error>> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(USERS)?;
        Ok(table.len()? as usize)
    }

    pub fn create_user(
        &self,
        user: &UserAccount,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let transaction = self.db.begin_write()?;
        authorize(&transaction, mutation)?;
        insert_account(&transaction, user)?;
        commit(transaction, mutation)?;
        Ok(())
    }

    pub fn root_folder(
        &self,
        owner_id: &str,
    ) -> Result<Option<FolderMetadata>, Box<dyn std::error::Error>> {
        self.get_folder(&root_folder_id(owner_id))
    }

    pub fn ensure_root_folder(
        &self,
        owner_id: &str,
    ) -> Result<FolderMetadata, Box<dyn std::error::Error>> {
        if let Some(folder) = self.root_folder(owner_id)? {
            return Ok(folder);
        }
        let root = FolderMetadata {
            id: root_folder_id(owner_id),
            owner_id: owner_id.to_owned(),
            parent_id: None,
            name: String::new(),
            created_at: now_secs(),
        };
        self.save_folder(&root)?;
        Ok(root)
    }

    pub fn save_folder(&self, folder: &FolderMetadata) -> Result<(), Box<dyn std::error::Error>> {
        let json = serde_json::to_string(folder)?;
        let transaction = self.db.begin_write()?;
        {
            let mut table = transaction.open_table(FOLDERS)?;
            table.insert(folder.id.as_str(), json.as_str())?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn get_folder(
        &self,
        id: &str,
    ) -> Result<Option<FolderMetadata>, Box<dyn std::error::Error>> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(FOLDERS)?;
        table
            .get(id)?
            .map(|value| serde_json::from_str(value.value()))
            .transpose()
            .map_err(Into::into)
    }

    pub fn list_child_folders(
        &self,
        owner_id: &str,
        parent_id: Option<&str>,
    ) -> Result<Vec<FolderMetadata>, Box<dyn std::error::Error>> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(FOLDERS)?;
        let mut folders = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            let folder: FolderMetadata = serde_json::from_str(value.value())?;
            if folder.owner_id == owner_id && folder.parent_id.as_deref() == parent_id {
                folders.push(folder);
            }
        }
        folders.sort_by_cached_key(|folder| folder.name.to_lowercase());
        Ok(folders)
    }

    pub fn create_folder(
        &self,
        owner_id: &str,
        parent_id: Option<&str>,
        name: &str,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<FolderMetadata, Box<dyn std::error::Error>> {
        let transaction = self.db.begin_write()?;
        authorize(&transaction, mutation)?;
        let mut folders = transaction.open_table(FOLDERS)?;
        let parent_id = parent_id
            .map(str::to_owned)
            .unwrap_or_else(|| root_folder_id(owner_id));
        {
            let parent = folders
                .get(parent_id.as_str())?
                .ok_or("Parent folder not found")?;
            let parent: FolderMetadata = serde_json::from_str(parent.value())?;
            if parent.owner_id != owner_id {
                return Err("Access denied".into());
            }
        }
        for entry in folders.iter()? {
            let (_, value) = entry?;
            let folder: FolderMetadata = serde_json::from_str(value.value())?;
            if folder.owner_id == owner_id
                && folder.parent_id.as_deref() == Some(parent_id.as_str())
                && folder.name == name
            {
                return Err("Folder already exists".into());
            }
        }
        let folder = FolderMetadata {
            id: uuid::Uuid::new_v4().to_string(),
            owner_id: owner_id.to_owned(),
            parent_id: Some(parent_id),
            name: name.to_owned(),
            created_at: now_secs(),
        };
        let json = serde_json::to_string(&folder)?;
        folders.insert(folder.id.as_str(), json.as_str())?;
        drop(folders);
        commit(transaction, mutation)?;
        Ok(folder)
    }

    pub fn rename_folder(
        &self,
        owner_id: &str,
        id: &str,
        name: &str,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<Option<FolderMetadata>, Box<dyn std::error::Error>> {
        let transaction = self.db.begin_write()?;
        authorize(&transaction, mutation)?;
        let mut folders = transaction.open_table(FOLDERS)?;
        let Some(mut folder) = ({
            let value = folders.get(id)?;
            value.map(|value| serde_json::from_str::<FolderMetadata>(value.value()))
        })
        .transpose()?
        else {
            return Ok(None);
        };
        if folder.owner_id != owner_id {
            return Err("Access denied".into());
        }
        if folder.parent_id.is_none() {
            return Err("Root folder cannot be renamed".into());
        }
        for entry in folders.iter()? {
            let (key, value) = entry?;
            if key.value() == id {
                continue;
            }
            let other: FolderMetadata = serde_json::from_str(value.value())?;
            if other.owner_id == owner_id
                && other.parent_id == folder.parent_id
                && other.name == name
            {
                return Err("Folder already exists".into());
            }
        }
        folder.name = name.to_owned();
        let json = serde_json::to_string(&folder)?;
        folders.insert(id, json.as_str())?;
        drop(folders);
        commit(transaction, mutation)?;
        Ok(Some(folder))
    }

    pub fn get_user(&self, id: &str) -> Result<Option<UserAccount>, Box<dyn std::error::Error>> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(USERS)?;
        table
            .get(id)?
            .map(|value| serde_json::from_str(value.value()))
            .transpose()
            .map_err(Into::into)
    }

    pub fn get_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<UserAccount>, Box<dyn std::error::Error>> {
        let transaction = self.db.begin_read()?;
        let users = transaction.open_table(USERS)?;
        let mut found = None;
        for row in users.iter()? {
            let (id, value) = row?;
            let user: UserAccount = serde_json::from_str(value.value())?;
            if user.id != id.value() {
                return Err("Account identifier mismatch".into());
            }
            if user.username == username {
                if found.is_some() {
                    return Err("Multiple accounts have this username".into());
                }
                found = Some(user);
            }
        }
        Ok(found)
    }

    pub fn list_users(&self) -> Result<Vec<UserAccount>, Box<dyn std::error::Error>> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(USERS)?;
        let mut users = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            users.push(serde_json::from_str(value.value())?);
        }
        users.sort_by(|left: &UserAccount, right: &UserAccount| left.username.cmp(&right.username));
        Ok(users)
    }

    pub fn rename_user(
        &self,
        id: &str,
        username: &str,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<Option<UserAccount>, Box<dyn std::error::Error>> {
        let transaction = self.db.begin_write()?;
        authorize(&transaction, mutation)?;
        let mut user = {
            let users = transaction.open_table(USERS)?;
            let Some(value) = users.get(id)? else {
                return Ok(None);
            };
            serde_json::from_str::<UserAccount>(value.value())?
        };
        if user.username == username {
            return Ok(Some(user));
        }
        ensure_username_available(&transaction.open_table(USERS)?, username)?;
        let old_username = std::mem::replace(&mut user.username, username.to_owned());
        let json = serde_json::to_string(&user)?;
        {
            let mut names = transaction.open_table(USERNAMES)?;
            names.remove(old_username.as_str())?;
            names.insert(username, id)?;
        }
        {
            let mut users = transaction.open_table(USERS)?;
            users.insert(id, json.as_str())?;
        }
        commit(transaction, mutation)?;
        Ok(Some(user))
    }

    pub fn update_account(
        &self,
        user: &mut UserAccount,
        mutation: Option<&Mutation<'_>>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let transaction = self.db.begin_write()?;
        authorize(&transaction, mutation)?;
        {
            let mut users = transaction.open_table(USERS)?;
            let previous: UserAccount = serde_json::from_str(
                users
                    .get(user.id.as_str())?
                    .ok_or("Account missing")?
                    .value(),
            )?;
            if user.username != previous.username
                || previous.auth_version != user.auth_version
                || previous.deletion_pending
            {
                return Err("Account changed".into());
            }
            user.auth_version = previous
                .auth_version
                .checked_add(1)
                .ok_or("Session version exhausted")?;
            users.insert(user.id.as_str(), serde_json::to_string(user)?.as_str())?;
        }
        commit(transaction, mutation)?;
        Ok(())
    }
}

pub(crate) fn insert_account(
    transaction: &redb::WriteTransaction,
    user: &UserAccount,
) -> Result<(), Box<dyn std::error::Error>> {
    let json = serde_json::to_string(user)?;
    {
        let mut users = transaction.open_table(USERS)?;
        if users.get(user.id.as_str())?.is_some() {
            return Err("Account ID already exists".into());
        }
        ensure_username_available(&users, &user.username)?;
        users.insert(user.id.as_str(), json.as_str())?;
    }
    transaction
        .open_table(USERNAMES)?
        .insert(user.username.as_str(), user.id.as_str())?;
    let root = FolderMetadata {
        id: root_folder_id(&user.id),
        owner_id: user.id.clone(),
        parent_id: None,
        name: String::new(),
        created_at: now_secs(),
    };
    let root_json = serde_json::to_string(&root)?;
    {
        let mut folders = transaction.open_table(FOLDERS)?;
        folders.insert(root.id.as_str(), root_json.as_str())?;
    }
    Ok(())
}

pub(crate) fn check_initial_admin(
    transaction: &redb::ReadTransaction,
    admin: &UserAccount,
) -> Result<(), Box<dyn std::error::Error>> {
    let names = transaction.open_table(USERNAMES)?;
    let folders = transaction.open_table(FOLDERS)?;
    let root = folders
        .get(root_folder_id(&admin.id).as_str())?
        .ok_or("Missing administrator root")?;
    let root: FolderMetadata = serde_json::from_str(root.value())?;
    if names.len()? != 1
        || names
            .get(admin.username.as_str())?
            .is_none_or(|id| id.value() != admin.id)
        || folders.len()? != 1
        || root.id != root_folder_id(&admin.id)
        || root.owner_id != admin.id
        || root.parent_id.is_some()
        || !root.name.is_empty()
    {
        return Err("Invalid initial account links".into());
    }
    Ok(())
}

fn ensure_username_available(
    users: &impl ReadableTable<&'static str, &'static str>,
    username: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    for entry in users.iter()? {
        let (_, value) = entry?;
        let account: UserAccount = serde_json::from_str(value.value())?;
        if account.username == username {
            return Err("Username already exists".into());
        }
    }
    Ok(())
}

pub fn root_folder_id(owner_id: &str) -> String {
    format!("root-{owner_id}")
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
