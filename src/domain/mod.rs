use serde::{Deserialize, Serialize};

pub mod id;

pub struct StoredFile {
    pub id: String,
    pub filename: String,
    pub content: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FileMetadata {
    pub id: String,
    pub filename: String,
    pub size: u64,
    pub created_at: u64,
    #[serde(default)]
    pub owner_id: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FolderMetadata {
    pub id: String,
    pub owner_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub created_at: u64,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct BulkDeleteRequest {
    pub ids: Vec<String>,
}

#[derive(Deserialize)]
pub struct CreateUserRequest {
    #[serde(default)]
    pub role: UserRole,
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct UsernameRequest {
    pub username: String,
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub password: String,
    pub confirmation: String,
}

#[derive(Deserialize)]
pub struct CreateFolderRequest {
    pub parent_id: Option<String>,
    pub name: String,
}

#[derive(Deserialize)]
pub struct RenameFolderRequest {
    pub name: String,
}

#[derive(Deserialize)]
pub struct MoveFilesRequest {
    pub ids: Vec<String>,
    pub folder_id: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    Admin,
    #[default]
    User,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserAccount {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub auth_version: u64,
    #[serde(default = "default_active")]
    pub active: bool,
    #[serde(default)]
    pub deletion_pending: bool,
    pub role: UserRole,
    pub password_change_required: bool,
    pub encrypted_data_key: String,
}

fn default_active() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserUpdate {
    Role(UserRole),
    Active(bool),
    Password(String),
}

#[derive(Serialize)]
pub struct UserInfo {
    pub active: bool,
    pub deletion_pending: bool,
    pub id: String,
    pub username: String,
    pub role: UserRole,
    pub password_change_required: bool,
}

impl From<&UserAccount> for UserInfo {
    fn from(account: &UserAccount) -> Self {
        Self {
            active: account.active,
            deletion_pending: account.deletion_pending,
            id: account.id.clone(),
            username: account.username.clone(),
            role: account.role,
            password_change_required: account.password_change_required,
        }
    }
}
