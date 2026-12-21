use super::*;
use crate::{
    domain::{CreateUserRequest, UserAccount, UserInfo, UserRole, UserUpdate, UsernameRequest},
    web::{admin, error::ApiError},
};
use axum::routing::patch;

pub(super) fn routes() -> Router<Service> {
    Router::new()
        .route("/admin", get(page))
        .route("/admin/users", get(list).post(create))
        .route("/admin/users/{id}", patch(update).delete(remove))
        .route("/admin/users/{id}/name", put(rename))
        .route(
            "/admin/users/{id}/request-password-change",
            post(require_password),
        )
}

fn rejected(status: StatusCode) -> ApiError {
    ApiError::RequestRejected {
        status,
        message: status.canonical_reason().unwrap_or("Request failed").into(),
    }
}

async fn run<T: Send + 'static>(
    service: Service,
    jar: CookieJar,
    work: impl FnOnce(&Service, &Job, UserAccount) -> Result<T> + Send + 'static,
) -> std::result::Result<T, ApiError> {
    let (job, _, _) = service.admit(None).map_err(rejected)?;
    let token = jar
        .get(service.cookie_name)
        .ok_or_else(|| rejected(StatusCode::UNAUTHORIZED))?
        .value()
        .to_owned();
    tokio::task::spawn_blocking(move || {
        let _accounts = service.account_lock.lock().unwrap();
        if job.cancelled() {
            return Err(rejected(StatusCode::SERVICE_UNAVAILABLE));
        }
        let session = service
            .gate
            .sessions
            .get(&token)
            .ok_or_else(|| rejected(StatusCode::UNAUTHORIZED))?;
        let actor = service
            .files
            .accounts()
            .get_user(&session.user_id)
            .map_err(|e| ApiError::internal("Load administrator", e))?
            .filter(|account| {
                account.active
                    && !account.deletion_pending
                    && !account.password_change_required
                    && account.role == UserRole::Admin
                    && account.auth_version == session.auth_version
            })
            .ok_or(ApiError::Forbidden)?;
        work(&service, &job, actor).map_err(|error| match error.downcast::<ApiError>() {
            Ok(error) => *error,
            Err(error) if error.to_string() == "Username already exists" => {
                ApiError::Conflict("Username already exists")
            }
            Err(error) => ApiError::internal("Manage account", error),
        })
    })
    .await
    .map_err(|e| ApiError::internal("Join account operation", e))?
}

fn revoke(service: &Service, id: &str) {
    let _state = service.gate.lifecycle.lock().unwrap();
    service.gate.sessions.revoke_user(id);
    if let Some(signal) = service.account_operations.lock().unwrap().remove(id) {
        signal.send_replace(());
    }
}

async fn page(State(service): State<Service>, jar: CookieJar) -> Response {
    match run(service, jar, |_, _, _| Ok(())).await {
        Ok(()) => (
            [(header::CACHE_CONTROL, "no-store")],
            Html(include_str!("../../../assets/admin.html")),
        )
            .into_response(),
        Err(ApiError::RequestRejected {
            status: StatusCode::SERVICE_UNAVAILABLE,
            ..
        }) => locked_page(),
        Err(error) => error.into_response(),
    }
}

async fn list(
    State(service): State<Service>,
    jar: CookieJar,
) -> std::result::Result<Json<Vec<serde_json::Value>>, ApiError> {
    run(service, jar, |service, _, actor| {
        let usage = service.files.account_usage()?;
        let mut result = Vec::new();
        for user in service.files.accounts().list_users()? {
            let (count, size) = usage.get(&user.id).copied().unwrap_or_default();
            let mut row = serde_json::to_value(UserInfo::from(&user))?;
            row["file_count"] = count.into();
            row["total_bytes"] = size.into();
            row["current"] = (actor.id == user.id).into();
            result.push(row);
        }
        Ok(Json(result))
    })
    .await
}

fn hash(password: String) -> Result<String> {
    let password = Zeroizing::new(password);
    if password.len() < crate::auth::MIN_PASSWORD_LEN {
        return Err(ApiError::BadRequest("Password must contain at least 8 bytes".into()).into());
    }
    crate::auth::hash_password(&password)
}

async fn create(
    State(service): State<Service>,
    jar: CookieJar,
    Json(input): Json<CreateUserRequest>,
) -> std::result::Result<StatusCode, ApiError> {
    run(service, jar, move |service, job, _| {
        crate::auth::validate_username(&input.username)
            .map_err(|e| ApiError::BadRequest(e.into()))?;
        let hash = hash(input.password)?;
        if job.cancelled() {
            return Err(rejected(StatusCode::SERVICE_UNAVAILABLE).into());
        }
        service
            .files
            .create_account(&job.root, input.username, hash, input.role)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

fn target(service: &Service, id: &str) -> Result<UserAccount> {
    Ok(service
        .files
        .accounts()
        .get_user(id)?
        .ok_or(ApiError::NotFound("Account not found"))?)
}

async fn rename(
    State(service): State<Service>,
    jar: CookieJar,
    Path(id): Path<String>,
    Json(input): Json<UsernameRequest>,
) -> std::result::Result<StatusCode, ApiError> {
    run(service, jar, move |service, _, _| {
        admin::editable(&target(service, &id)?)?;
        crate::auth::validate_username(&input.username)
            .map_err(|e| ApiError::BadRequest(e.into()))?;
        service.files.accounts().rename_user(&id, &input.username)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

async fn update(
    State(service): State<Service>,
    jar: CookieJar,
    Path(id): Path<String>,
    Json(input): Json<UserUpdate>,
) -> std::result::Result<StatusCode, ApiError> {
    run(service, jar, move |service, job, actor| {
        let input = match input {
            UserUpdate::Password(password) => UserUpdate::Password(hash(password)?),
            other => other,
        };
        if job.cancelled() {
            return Err(rejected(StatusCode::SERVICE_UNAVAILABLE).into());
        }
        let mut user = target(service, &id)?;
        let accounts = service.files.accounts();
        if admin::apply_update(&actor, &mut user, &accounts.list_users()?, input)? {
            accounts.update_account(&mut user)?;
            revoke(service, &id);
        }
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

async fn require_password(
    State(service): State<Service>,
    jar: CookieJar,
    Path(id): Path<String>,
) -> std::result::Result<StatusCode, ApiError> {
    run(service, jar, move |service, _, _| {
        let mut user = target(service, &id)?;
        admin::editable(&user)?;
        user.password_change_required = true;
        service.files.accounts().update_account(&mut user)?;
        revoke(service, &id);
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

async fn remove(
    State(service): State<Service>,
    jar: CookieJar,
    Path(id): Path<String>,
    Json(input): Json<UsernameRequest>,
) -> std::result::Result<StatusCode, ApiError> {
    run(service, jar, move |service, _, actor| {
        let mut user = target(service, &id)?;
        let accounts = service.files.accounts();
        if admin::mark_deletion(&actor, &mut user, &accounts.list_users()?, &input.username)? {
            accounts.update_account(&mut user)?;
        }
        revoke(service, &id);
        service
            .files
            .finish_account_deletion(&id, || service.gate.phase() != Phase::Unlocked)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}
