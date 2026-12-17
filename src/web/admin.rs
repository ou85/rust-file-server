use super::*;
use crate::domain::{CreateUserRequest, UserInfo, UserUpdate, UsernameRequest};
use std::collections::HashMap;

#[derive(serde::Serialize)]
pub(super) struct ListedUser {
    #[serde(flatten)]
    info: UserInfo,
    file_count: usize,
    total_bytes: u64,
    current: bool,
}

pub(super) async fn list_users(
    jar: CookieJar,
    State(app): State<Arc<App>>,
) -> ApiResult<Json<Vec<ListedUser>>> {
    let _accounts = app.accounts.lock().await;
    let admin = require_admin(&jar, &app)?;
    let users = app
        .metadata
        .list_users()
        .map_err(|error| ApiError::internal("List users", error))?;
    let mut usage = HashMap::new();
    for file in app
        .metadata
        .list_files()
        .map_err(|error| ApiError::internal("Measure user storage", error))?
    {
        if let Some(owner) = file.owner_id {
            let (count, bytes) = usage.entry(owner).or_insert((0, 0u64));
            *count += 1;
            *bytes = bytes.saturating_add(file.size);
        }
    }
    Ok(Json(
        users
            .iter()
            .map(|user| {
                let (file_count, total_bytes) = usage.remove(&user.id).unwrap_or_default();
                ListedUser {
                    info: user.into(),
                    file_count,
                    total_bytes,
                    current: user.id == admin.id,
                }
            })
            .collect(),
    ))
}

pub(super) async fn create_user(
    jar: CookieJar,
    State(app): State<Arc<App>>,
    request: Result<Json<CreateUserRequest>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<UserInfo>)> {
    require_admin(&jar, &app)?;
    let Json(request) = request.map_err(invalid_request)?;
    crate::auth::validate_username(&request.username)
        .map_err(|message| ApiError::BadRequest(message.into()))?;
    let user = UserAccount {
        id: uuid::Uuid::new_v4().to_string(),
        username: request.username,
        password_hash: crate::auth::hash_password(&request.password)
            .map_err(|error| ApiError::BadRequest(error.to_string()))?,
        auth_version: 1,
        active: true,
        deletion_pending: false,
        role: request.role,
        password_change_required: true,
        encrypted_data_key: app
            .crypto
            .create_wrapped_user_key()
            .map_err(|error| ApiError::internal("Create user encryption key", error))?,
    };
    let _accounts = app.accounts.lock().await;
    require_admin(&jar, &app)?;
    app.metadata
        .create_user(&user)
        .map_err(|error| ApiError::BadRequest(error.to_string()))?;
    tracing::info!(username = %user.username, "User account created");
    Ok((StatusCode::CREATED, Json(UserInfo::from(&user))))
}

fn invalid_request(error: JsonRejection) -> ApiError {
    ApiError::RequestRejected {
        status: error.status(),
        message: "Invalid account details".into(),
    }
}

fn target(app: &App, id: &str) -> ApiResult<UserAccount> {
    app.metadata
        .get_user(id)
        .map_err(|error| ApiError::internal("Read user account", error))?
        .ok_or(ApiError::NotFound("User not found"))
}

fn editable(user: &UserAccount) -> ApiResult<()> {
    if user.deletion_pending {
        return Err(ApiError::Conflict("Account deletion is pending"));
    }
    Ok(())
}

pub(super) async fn rename_user(
    jar: CookieJar,
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    request: Result<Json<UsernameRequest>, JsonRejection>,
) -> ApiResult<Json<UserInfo>> {
    let _accounts = app.accounts.lock().await;
    require_admin(&jar, &app)?;
    let Json(request) = request.map_err(invalid_request)?;
    editable(&target(&app, &id)?)?;
    crate::auth::validate_username(&request.username)
        .map_err(|message| ApiError::BadRequest(message.into()))?;
    let user = app
        .metadata
        .rename_user(&id, &request.username)
        .map_err(|error| ApiError::BadRequest(error.to_string()))?
        .ok_or(ApiError::NotFound("User not found"))?;
    tracing::info!(user_id = %id, "User account renamed");
    Ok(Json(UserInfo::from(&user)))
}

pub(super) async fn request_password_change(
    jar: CookieJar,
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
) -> ApiResult<Json<UserInfo>> {
    let mut accounts = app.accounts.lock().await;
    require_admin(&jar, &app)?;
    let mut user = target(&app, &id)?;
    editable(&user)?;
    user.password_change_required = true;
    apply_change(&app, &mut accounts, &mut user).await?;
    Ok(Json(UserInfo::from(&user)))
}

pub(super) async fn update_user(
    jar: CookieJar,
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    request: Result<Json<UserUpdate>, JsonRejection>,
) -> ApiResult<Json<UserInfo>> {
    require_admin(&jar, &app)?;
    let Json(update) = request.map_err(invalid_request)?;
    // Hash outside the admission lock and recheck privileges at commit.
    let update = match update {
        UserUpdate::Password(password) => UserUpdate::Password(
            crate::auth::hash_password(&password)
                .map_err(|error| ApiError::BadRequest(error.to_string()))?,
        ),
        other => other,
    };
    let mut accounts = app.accounts.lock().await;
    let admin = require_admin(&jar, &app)?;
    let mut user = target(&app, &id)?;
    editable(&user)?;
    match update {
        UserUpdate::Active(active) => {
            if !active && admin.id == id {
                return Err(ApiError::Forbidden);
            }
            if user.active == active {
                return Ok(Json(UserInfo::from(&user)));
            }
            if !active {
                protect_admin(&app, &user)?;
            }
            user.active = active;
        }
        UserUpdate::Role(role) => {
            if user.role == role {
                return Ok(Json(UserInfo::from(&user)));
            }
            protect_admin(&app, &user)?;
            user.role = role;
        }
        UserUpdate::Password(hash) => {
            user.password_hash = hash;
            user.password_change_required = true;
        }
    }
    apply_change(&app, &mut accounts, &mut user).await?;
    Ok(Json(UserInfo::from(&user)))
}

// Caller holds the account lock through authorization, check and commit.
fn protect_admin(app: &App, user: &UserAccount) -> ApiResult<()> {
    if user.role == UserRole::Admin && user.active {
        let users = app
            .metadata
            .list_users()
            .map_err(|error| ApiError::internal("Check administrators", error))?;
        if !users.iter().any(|other| {
            other.id != user.id
                && other.active
                && !other.deletion_pending
                && other.role == UserRole::Admin
        }) {
            return Err(ApiError::Conflict(
                "At least one active administrator is required",
            ));
        }
    }
    Ok(())
}

async fn apply_change(
    app: &App,
    accounts: &mut HashMap<String, crate::app::AccountOperations>,
    user: &mut UserAccount,
) -> ApiResult<()> {
    if let Some(operations) = accounts.get(&user.id) {
        operations.cancel().await;
    }
    accounts.remove(&user.id);
    app.metadata
        .update_account(user)
        .map_err(|error| ApiError::internal("Save account changes", error))?;
    app.sessions.revoke_user(&user.id);
    tracing::info!(user_id = %user.id, "Account updated and sessions revoked");
    Ok(())
}

pub(super) async fn delete_user(
    jar: CookieJar,
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    confirmation: Result<Json<UsernameRequest>, JsonRejection>,
) -> ApiResult<StatusCode> {
    let mut accounts = app.accounts.lock().await;
    let admin = require_admin(&jar, &app)?;
    let mut user = target(&app, &id)?;
    if admin.id == id {
        return Err(ApiError::Forbidden);
    }
    let Json(confirmation) = confirmation.map_err(invalid_request)?;
    if user.username != confirmation.username {
        return Err(ApiError::BadRequest("Username does not match".into()));
    }
    if !user.deletion_pending {
        protect_admin(&app, &user)?;
        user.active = false;
        user.deletion_pending = true;
        apply_change(&app, &mut accounts, &mut user).await?;
    }
    app.finish_deletion(&user).map_err(|error| {
        tracing::error!(user_id = %id, %error, "User deletion interrupted");
        ApiError::internal("Delete user", "Deletion pending")
    })?;
    tracing::info!(user_id = %id, "User deleted");
    Ok(StatusCode::NO_CONTENT)
}
