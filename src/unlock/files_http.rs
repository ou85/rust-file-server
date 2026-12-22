use super::*;
use crate::{
    config::PublicOrigin,
    domain::{ChangePasswordRequest, LoginRequest},
    key_store::files::Files,
    web::{inline_safe, parse_single_range, secure_file_headers},
};
use axum::{
    Json,
    body::{Body, Bytes},
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query},
    http::{HeaderMap, HeaderValue, header},
    response::Html,
    routing::{get, post, put},
};
use axum_extra::extract::CookieJar;
use futures::{StreamExt, stream};
use rust_file_server::rfs2_file::{BLOCK, Reader};
use std::net::SocketAddr;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use uuid::Uuid;
use zeroize::Zeroizing;

mod csrf;
mod login_limits;
use login_limits::LoginLimits;

const LOGIN_BODY_LIMIT: usize = 8192;
const LOGIN_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct Service {
    account_lock: Arc<Mutex<()>>,
    account_operations: Arc<Mutex<std::collections::HashMap<String, watch::Sender<()>>>>,
    uploads: Arc<Mutex<UploadRegistry>>,
    gate: Arc<Gate>,
    files: Arc<Files>,
    permits: Arc<Semaphore>,
    login_limits: Arc<LoginLimits>,
    cookie_name: &'static str,
    cookie_path: &'static str,
    public_origin: Option<PublicOrigin>,
}

struct Job {
    root: Arc<SecretKey>,
    gate: Arc<Gate>,
    credential: Option<(String, crate::auth::Session)>,
    cancelled: watch::Receiver<()>,
    account_cancelled: Option<watch::Receiver<()>>,
    _permit: OwnedSemaphorePermit,
}

impl Job {
    fn mutation(&self) -> Mutation<'_> {
        let (token, session) = self.credential.as_ref().expect("authenticated job");
        Mutation {
            gate: &self.gate,
            token,
            session,
        }
    }

    fn check(&self) -> HttpResult<()> {
        if self.cancelled.has_changed().unwrap_or(true)
            || self
                .account_cancelled
                .as_ref()
                .is_some_and(|signal| signal.has_changed().unwrap_or(true))
        {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if self
            .token()
            .is_some_and(|token| !self.gate.sessions.is_live(token))
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }

    fn cancelled(&self) -> bool {
        self.check().is_err()
    }

    fn token(&self) -> Option<&str> {
        self.credential.as_ref().map(|(token, _)| token.as_str())
    }

    fn upload_progress(&self, bytes: &[u8]) -> HttpResult<()> {
        if !bytes.is_empty() && !self.gate.sessions.progress(self.mutation().token) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }

    async fn wait_cancelled(&self) -> StatusCode {
        let mut global = self.cancelled.clone();
        tokio::select! {
            biased;
            _ = wait_for_cancel(&mut global, self.account_cancelled.clone()) => StatusCode::SERVICE_UNAVAILABLE,
            _ = self.gate.sessions.wait_revoked(self.token()) => StatusCode::UNAUTHORIZED,
        }
    }
}

async fn wait_for_cancel(global: &mut watch::Receiver<()>, account: Option<watch::Receiver<()>>) {
    if let Some(mut account) = account {
        tokio::select! { _ = global.changed() => {}, _ = account.changed() => {} }
    } else {
        let _ = global.changed().await;
    }
}

type HttpResult<T> = std::result::Result<T, StatusCode>;

fn internal(error: impl std::fmt::Display) -> StatusCode {
    tracing::warn!(%error, "Experimental file operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

fn mutation_status(error: &(dyn Error + 'static)) -> Option<StatusCode> {
    error
        .downcast_ref::<MutationDenied>()
        .map(|denied| match denied {
            MutationDenied::Revoked => StatusCode::UNAUTHORIZED,
            MutationDenied::Locked => StatusCode::SERVICE_UNAVAILABLE,
        })
}

fn mutation_error(error: Box<dyn Error>) -> StatusCode {
    mutation_status(&*error).unwrap_or_else(|| internal(error))
}

impl Service {
    fn new(
        gate: Arc<Gate>,
        files: Arc<Files>,
        experimental: bool,
        public_origin: Option<PublicOrigin>,
    ) -> Self {
        Self {
            account_lock: Arc::default(),
            account_operations: Arc::default(),
            uploads: Arc::default(),
            gate,
            files,
            cookie_name: if experimental {
                "rfs2_session"
            } else {
                "rfs_session"
            },
            cookie_path: if experimental { "/experimental" } else { "/" },
            public_origin,
            permits: Arc::new(Semaphore::new(16)),
            login_limits: Arc::default(),
        }
    }

    fn session_cookie(&self, token: &str, expire: bool) -> HttpResult<HeaderValue> {
        let secure = if self.public_origin.is_some() {
            "; Secure"
        } else {
            ""
        };
        let expires = if expire { "; Max-Age=0" } else { "" };
        HeaderValue::from_str(&format!(
            "{}={token}; Path={}; HttpOnly; SameSite=Strict{secure}{expires}",
            self.cookie_name, self.cookie_path
        ))
        .map_err(internal)
    }

    fn admit(
        &self,
        jar: Option<&CookieJar>,
    ) -> HttpResult<(Arc<Job>, Option<String>, watch::Receiver<()>)> {
        let state = self.gate.lifecycle.lock().unwrap();
        let root = state
            .key
            .as_ref()
            .filter(|_| state.phase == Phase::Unlocked)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let credential = match jar {
            Some(jar) => {
                let token = jar
                    .get(self.cookie_name)
                    .ok_or(StatusCode::UNAUTHORIZED)?
                    .value();
                let session = self
                    .gate
                    .sessions
                    .access(token)
                    .ok_or(StatusCode::UNAUTHORIZED)?;
                if session.role != crate::domain::UserRole::User {
                    return Err(StatusCode::FORBIDDEN);
                }
                if session.password_change_required {
                    return Err(StatusCode::FORBIDDEN);
                }
                Some((token.to_owned(), session))
            }
            None => None,
        };
        let owner = credential
            .as_ref()
            .map(|(_, session)| session.user_id.clone());
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        Ok((
            Arc::new(Job {
                root: root.clone(),
                gate: self.gate.clone(),
                credential,
                cancelled: state.operations.subscribe(),
                account_cancelled: owner.as_ref().map(|id| {
                    self.account_operations
                        .lock()
                        .unwrap()
                        .entry(id.clone())
                        .or_insert_with(|| watch::channel(()).0)
                        .subscribe()
                }),
                _permit: permit,
            }),
            owner,
            state.bodies.subscribe(),
        ))
    }
}

#[cfg(test)]
fn routes(gate: Arc<Gate>, files: Arc<Files>) -> Router {
    file_routes(gate, files, true, None)
}

pub(super) fn file_routes(
    gate: Arc<Gate>,
    files: Arc<Files>,
    experimental: bool,
    public_origin: Option<PublicOrigin>,
) -> Router {
    let service = Service::new(gate, files, experimental, public_origin);
    let (login_path, file_path) = if experimental {
        ("/experimental/login", "/experimental/files/{id}")
    } else {
        ("/login", "/files/{id}")
    };
    Router::new()
        .route(
            login_path,
            post(login).layer(DefaultBodyLimit::max(LOGIN_BODY_LIMIT)),
        )
        .merge(if experimental {
            Router::new()
        } else {
            Router::new()
                .route("/", get(home))
                .merge(admin_http::routes())
                .route("/files", get(list_files).delete(bulk_delete))
                .route("/files/move", post(move_files))
                .route("/files/{id}/rename", put(rename_file))
                .route(
                    "/files/upload",
                    post(multipart_upload).layer(DefaultBodyLimit::disable()),
                )
                .route("/uploads/{id}/cancel", post(cancel_upload))
                .route("/files/{id}/{action}", get(browser_file))
                .route("/folders", get(list_folders).post(create_folder))
                .route("/folders/{id}", put(rename_folder).delete(delete_folder))
                .route("/me", get(me))
                .route("/storage", get(storage_usage))
                .route("/assets/icons/{name}", get(icon))
                .route("/login", get(login_page))
                .route(
                    "/change-password",
                    get(change_password_page).post(change_password),
                )
                .route("/logout", post(logout))
        })
        .route(file_path, get(download).merge(put(upload)).delete(delete))
        .route_layer(middleware::from_fn_with_state(
            service.clone(),
            csrf::protect,
        ))
        .layer(DefaultBodyLimit::max(8192))
        .with_state(service)
}

async fn icon(
    State(service): State<Service>,
    jar: CookieJar,
    Path(name): Path<String>,
) -> HttpResult<Response> {
    let (_job, _, _) = service.admit(Some(&jar))?;
    crate::web::gui::icon(&name)
        .map(IntoResponse::into_response)
        .map_err(|_| StatusCode::NOT_FOUND)
}

fn session(service: &Service, jar: &CookieJar) -> Option<crate::auth::Session> {
    jar.get(service.cookie_name)
        .and_then(|cookie| service.gate.sessions.access(cookie.value()))
}

async fn home(State(service): State<Service>, jar: CookieJar) -> Response {
    if service.gate.phase() != Phase::Unlocked {
        return locked_page();
    }
    match session(&service, &jar) {
        None => axum::response::Redirect::to("/login").into_response(),
        Some(session) if session.password_change_required => {
            axum::response::Redirect::to("/change-password").into_response()
        }
        Some(session) if session.role == crate::domain::UserRole::User => {
            csrf::page(include_str!("../../assets/ui.html"), &session.csrf_token)
        }
        Some(_) => axum::response::Redirect::to("/admin").into_response(),
    }
}

#[derive(serde::Deserialize)]
struct BrowseQuery {
    folder_id: Option<String>,
    parent_id: Option<String>,
    search: Option<String>,
    sort: Option<String>,
    page: Option<usize>,
    per_page: Option<usize>,
}

async fn browse(
    service: Service,
    jar: CookieJar,
    folder: Option<String>,
) -> HttpResult<(
    crate::domain::FolderMetadata,
    Vec<crate::domain::FolderMetadata>,
    Vec<serde_json::Value>,
)> {
    let (job, owner, _) = service.admit(Some(&jar))?;
    let owner = owner.ok_or(StatusCode::UNAUTHORIZED)?;
    let files = service.files.clone();
    tokio::task::spawn_blocking(move || {
        let result = files.browse(&owner, folder.as_deref()).map_err(internal)?;
        job.check()?;
        result.ok_or(StatusCode::NOT_FOUND)
    })
    .await
    .map_err(internal)?
}

async fn list_folders(
    State(service): State<Service>,
    jar: CookieJar,
    Query(query): Query<BrowseQuery>,
) -> HttpResult<Json<serde_json::Value>> {
    let (current, folders, _) = browse(service, jar, query.parent_id).await?;
    Ok(Json(
        serde_json::json!({"current":current,"folders":folders}),
    ))
}

async fn list_files(
    State(service): State<Service>,
    jar: CookieJar,
    Query(query): Query<BrowseQuery>,
) -> HttpResult<Json<serde_json::Value>> {
    let (_, _, mut entries) = browse(service, jar, query.folder_id).await?;
    let search = query.search.unwrap_or_default().to_lowercase();
    entries.retain(|file| {
        file["filename"]
            .as_str()
            .unwrap_or("")
            .to_lowercase()
            .contains(&search)
    });
    let sort = query.sort.as_deref().unwrap_or("recent");
    entries.sort_by(|a, b| {
        let name = || {
            a["filename"]
                .as_str()
                .unwrap_or("")
                .to_lowercase()
                .cmp(&b["filename"].as_str().unwrap_or("").to_lowercase())
        };
        let number = |field: &str| a[field].as_u64().cmp(&b[field].as_u64());
        let order = match sort {
            "name-asc" => name(),
            "name-desc" => name().reverse(),
            "size-asc" => number("size"),
            "size-desc" => number("size").reverse(),
            "oldest" => number("created_at"),
            _ => number("modified_at").reverse(),
        };
        order.then_with(|| a["id"].as_str().cmp(&b["id"].as_str()))
    });
    let total = entries.len();
    let per_page = query.per_page.unwrap_or(20).clamp(1, 100);
    let page = query
        .page
        .unwrap_or(1)
        .max(1)
        .min(total.saturating_sub(1) / per_page + 1);
    let entries: Vec<_> = entries
        .into_iter()
        .skip((page - 1) * per_page)
        .take(per_page)
        .collect();
    Ok(Json(
        serde_json::json!({"files":entries,"page":page,"per_page":per_page,"total":total}),
    ))
}

async fn login_page(State(service): State<Service>) -> Response {
    if service.gate.phase() != Phase::Unlocked {
        locked_page()
    } else {
        Html(include_str!("../../assets/login.html")).into_response()
    }
}

async fn change_password_page(State(service): State<Service>, jar: CookieJar) -> Response {
    if service.gate.phase() != Phase::Unlocked {
        return locked_page();
    }
    match session(&service, &jar) {
        Some(session) if session.password_change_required => csrf::page(
            include_str!("../../assets/change_password.html"),
            &session.csrf_token,
        ),
        Some(_) => axum::response::Redirect::to("/").into_response(),
        None => axum::response::Redirect::to("/login").into_response(),
    }
}

fn locked_page() -> Response {
    Html("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>RSFS · Locked</title><main><h1>Storage is Locked</h1><p>Unlock storage using the local control socket.</p></main></html>").into_response()
}

async fn logout(State(service): State<Service>, jar: CookieJar) -> HttpResult<Response> {
    if let Some(cookie) = jar.get(service.cookie_name) {
        let _state = service.gate.lifecycle.lock().unwrap();
        service.gate.sessions.remove(cookie.value());
    }
    let cookie = service.session_cookie("", true)?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response())
}

async fn change_password(
    State(service): State<Service>,
    jar: CookieJar,
    request: Request,
) -> HttpResult<Response> {
    let mut lease = service
        .gate
        .admit()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let current = session(&service, &jar).ok_or(StatusCode::UNAUTHORIZED)?;
    let old_token = jar
        .get(service.cookie_name)
        .ok_or(StatusCode::UNAUTHORIZED)?
        .value()
        .to_owned();
    if !current.password_change_required {
        return Err(StatusCode::FORBIDDEN);
    }
    use axum::extract::FromRequest;
    let Json(ChangePasswordRequest {
        password,
        confirmation,
    }) = tokio::select! {
        biased;
        _ = lease.changed() => return Err(StatusCode::SERVICE_UNAVAILABLE),
        _ = service.gate.sessions.wait_revoked(Some(&old_token)) => return Err(StatusCode::UNAUTHORIZED),
        result = Json::<ChangePasswordRequest>::from_request(request, &()) => result.map_err(|_| StatusCode::BAD_REQUEST)?,
    };
    let password = Zeroizing::new(password);
    let confirmation = Zeroizing::new(confirmation);
    if *password != *confirmation {
        return Err(StatusCode::BAD_REQUEST);
    }
    let hash = tokio::task::spawn_blocking(move || {
        crate::auth::hash_password(&password).map_err(|error| error.to_string())
    })
    .await
    .map_err(internal)?
    .map_err(internal)?;
    let worker = service.clone();
    let issued = tokio::task::spawn_blocking(move || {
        let _accounts = worker.account_lock.lock().unwrap();
        if lease.has_changed().unwrap_or(true) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if !worker.gate.sessions.is_live(&old_token) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let updated = worker
            .files
            .change_password(
                &current.user_id,
                current.auth_version,
                &hash,
                Some(&Mutation {
                    gate: &worker.gate,
                    token: &old_token,
                    session: &current,
                }),
            )
            .map_err(mutation_error)?;
        let state = worker.gate.lifecycle.lock().unwrap();
        if state.phase != Phase::Unlocked || lease.has_changed().unwrap_or(true) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        worker.gate.sessions.revoke_user(&updated.id);
        worker.gate.sessions.create(&updated).map_err(internal)
    })
    .await
    .map_err(internal)??;
    session_response(&service, issued)
}

fn session_response(service: &Service, (token, csrf): (String, String)) -> HttpResult<Response> {
    let cookie = service.session_cookie(&token, false)?;
    let mut response = (StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response();
    response.headers_mut().insert(
        csrf::TOKEN_HEADER,
        HeaderValue::from_str(&csrf).map_err(internal)?,
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn read_login(request: Request, timeout: Duration) -> HttpResult<LoginRequest> {
    use axum::extract::FromRequest;
    tokio::time::timeout(timeout, Json::<LoginRequest>::from_request(request, &()))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map(|Json(input)| input)
        .map_err(|error| {
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            }
        })
}

async fn login(State(service): State<Service>, request: Request) -> HttpResult<Response> {
    let mut lease = service
        .gate
        .admit()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
        .0
        .ip()
        .to_canonical();
    if !service.login_limits.admit_ip(ip) {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let reader = service
        .login_limits
        .readers
        .try_acquire()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let LoginRequest { username, password } = tokio::select! {
        biased;
        _ = lease.changed() => return Err(StatusCode::SERVICE_UNAVAILABLE),
        result = read_login(request, LOGIN_READ_TIMEOUT) => result?,
    };
    drop(reader);
    let password = Zeroizing::new(password);
    if !service.login_limits.admit_username(ip, &username) {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let permit = service
        .login_limits
        .verifiers
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let worker = service.clone();
    let issued = tokio::task::spawn_blocking(move || {
        if lease.has_changed().unwrap_or(true) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let result = worker.files.login(&username, &password);
        drop(password);
        drop(permit);
        let user = result.map_err(internal)?.ok_or(StatusCode::UNAUTHORIZED)?;
        let _accounts = worker.account_lock.lock().unwrap();
        let current = worker
            .files
            .accounts()
            .get_user(&user.id)
            .map_err(internal)?
            .filter(|current| {
                current.auth_version == user.auth_version && current.username == user.username
            })
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let state = worker.gate.lifecycle.lock().unwrap();
        if state.phase != Phase::Unlocked || lease.has_changed().unwrap_or(true) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        worker.gate.sessions.create(&current).map_err(internal)
    })
    .await
    .map_err(internal)??;
    session_response(&service, issued)
}

async fn upload(
    State(service): State<Service>,
    jar: CookieJar,
    Path(id): Path<String>,
    request: Request,
) -> HttpResult<Response> {
    let (job, owner, _) = service.admit(Some(&jar))?;
    let owner = owner.expect("authenticated request has owner");
    let id = Uuid::parse_str(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut body = request.into_body().into_data_stream();
    let files = service.files.clone();
    let worker = job.clone();
    let mut writer = tokio::task::spawn_blocking(move || {
        let result = files
            .begin_upload(&worker.root, &owner, id, Some(&worker.mutation()))
            .map_err(mutation_error);
        // Keep admission alive even if dropping the HTTP future detaches this task.
        (result, worker)
    })
    .await
    .map_err(internal)?
    .0?;
    loop {
        let bytes = tokio::select! {
            biased;
            status = job.wait_cancelled() => return Err(status),
            item = body.next() => match item {
                Some(Ok(bytes)) => bytes,
                Some(Err(_)) => return Err(StatusCode::BAD_REQUEST),
                None => break,
            },
        };
        let worker = job.clone();
        writer = tokio::task::spawn_blocking(move || {
            worker.check()?;
            writer.push(&bytes).map_err(internal)?;
            worker.upload_progress(&bytes)?;
            Ok::<_, StatusCode>(writer)
        })
        .await
        .map_err(internal)??;
    }
    let size = tokio::task::spawn_blocking(move || {
        writer
            .finish(|| job.cancelled(), Some(&job.mutation()))
            .map_err(|error| job.check().err().unwrap_or_else(|| mutation_error(error)))
    })
    .await
    .map_err(internal)??;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "size": size })),
    )
        .into_response())
}

async fn delete(
    State(service): State<Service>,
    jar: CookieJar,
    Path(id): Path<String>,
) -> HttpResult<StatusCode> {
    let (job, owner, _) = service.admit(Some(&jar))?;
    let owner = owner.expect("authenticated request has owner");
    let id = Uuid::parse_str(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    let deleted = tokio::task::spawn_blocking(move || {
        service
            .files
            .delete(&owner, id, || job.cancelled(), Some(&job.mutation()))
            .map_err(|error| job.check().err().unwrap_or_else(|| mutation_error(error)))
    })
    .await
    .map_err(internal)??;
    Ok(if deleted {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    })
}

#[derive(Default, serde::Deserialize)]
struct Name {
    name: Option<String>,
}

struct Plaintext(Zeroizing<Vec<u8>>);
impl AsRef<[u8]> for Plaintext {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

async fn download(
    State(service): State<Service>,
    jar: CookieJar,
    Path(id): Path<String>,
    Query(name): Query<Name>,
    headers: HeaderMap,
) -> HttpResult<Response> {
    transfer(service, jar, id, name.name, headers, None).await
}

async fn browser_file(
    State(service): State<Service>,
    jar: CookieJar,
    Path((id, action)): Path<(String, String)>,
    headers: HeaderMap,
) -> HttpResult<Response> {
    transfer(service, jar, id, None, headers, Some(action)).await
}

async fn transfer(
    service: Service,
    jar: CookieJar,
    id: String,
    requested_name: Option<String>,
    headers: HeaderMap,
    action: Option<String>,
) -> HttpResult<Response> {
    let (job, owner, mut body_cancel) = service.admit(Some(&jar))?;
    let owner = owner.expect("authenticated request has owner");
    let id = Uuid::parse_str(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    let files = service.files.clone();
    let worker = job.clone();
    let (reader, size, filename, action) = tokio::task::spawn_blocking(move || {
        let result = (|| {
            let (reader, size) = files
                .open_file(&worker.root, &owner, id)
                .map_err(internal)?
                .ok_or(StatusCode::NOT_FOUND)?;
            let filename = if action.is_some() {
                files
                    .file_details(&owner, id)
                    .map_err(internal)?
                    .map_or_else(|| id.to_string(), |details| details.filename)
            } else {
                requested_name.unwrap_or_else(|| "file".to_owned())
            };
            Ok::<_, StatusCode>((reader, size, filename, action))
        })();
        (result, worker)
    })
    .await
    .map_err(internal)?
    .0?;
    job.check()?;
    let filename = filename.as_str();
    match action.as_deref() {
        Some("player") => {
            return crate::web::gui::video_page(filename, &id.to_string())
                .map_err(|_| StatusCode::NOT_FOUND);
        }
        Some("download" | "open" | "stream") | None => {}
        _ => return Err(StatusCode::NOT_FOUND),
    }
    let mime = crate::web::guess_mime(filename);
    let mut response_headers = secure_file_headers(
        &mime,
        filename,
        action.as_deref() != Some("download") && inline_safe(&mime, filename),
    )
    .map_err(internal)?;
    response_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    let range = headers
        .get(header::RANGE)
        .map(|value| value.to_str())
        .transpose()
        .map_err(|_| ())
        .and_then(|range| parse_single_range(range, size));
    let (status, start, end) = match range {
        Err(()) => {
            response_headers.insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes */{size}")).map_err(internal)?,
            );
            response_headers.remove(header::CONTENT_DISPOSITION);
            return Ok((StatusCode::RANGE_NOT_SATISFIABLE, response_headers).into_response());
        }
        Ok(Some((start, end))) => {
            response_headers.insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {start}-{end}/{size}")).map_err(internal)?,
            );
            (StatusCode::PARTIAL_CONTENT, start, end + 1)
        }
        Ok(None) => (StatusCode::OK, 0, size),
    };
    response_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(end - start));
    let (send, receive) = mpsc::channel(1);
    let account_cancel = job.account_cancelled.clone();
    let token = job.mutation().token.to_owned();
    let progress_token = token.clone();
    let gate = job.gate.clone();
    let progress_gate = gate.clone();
    tokio::spawn(produce(reader, job, send, start, end, id));
    let body = stream::unfold(receive, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    })
    .take_while(move |item| {
        // Count bytes handed to the HTTP body, rather than prefetched bytes.
        std::future::ready(match item {
            Ok(bytes) if !bytes.is_empty() => progress_gate.sessions.progress(&progress_token),
            _ => true,
        })
    })
    .take_until(async move {
        tokio::select! {
            _ = wait_for_cancel(&mut body_cancel, account_cancel) => {}
            _ = gate.sessions.wait_revoked(Some(&token)) => {}
        }
    });
    Ok((status, response_headers, Body::from_stream(body)).into_response())
}

async fn produce(
    mut reader: Reader<std::fs::File>,
    job: Arc<Job>,
    send: mpsc::Sender<io::Result<Bytes>>,
    mut start: u64,
    end: u64,
    id: Uuid,
) {
    while start < end {
        let permit = tokio::select! {
            biased;
            _ = job.wait_cancelled() => return,
            result = send.reserve() => match result { Ok(permit) => permit, Err(_) => return },
        };
        let worker = job.clone();
        let index = start / BLOCK as u64;
        let result = tokio::task::spawn_blocking(move || {
            let _worker = worker;
            let mut plain = Zeroizing::new(Vec::new());
            let result = reader
                .read_block(index, &mut plain)
                .map(|()| Bytes::from_owner(Plaintext(plain)));
            (reader, result)
        })
        .await;
        let bytes = match result {
            Ok((next, Ok(bytes))) => {
                reader = next;
                bytes
            }
            Ok((_, Err(error))) => {
                tracing::warn!(file_id = %id, %error, "RFS2 read failed");
                permit.send(Err(error));
                return;
            }
            Err(_) => {
                permit.send(Err(io::Error::other("RFS2 worker failed")));
                return;
            }
        };
        if job.cancelled() || send.is_closed() {
            return;
        }
        let skip = (start % BLOCK as u64) as usize;
        let count = (end - start).min((bytes.len() - skip) as u64) as usize;
        permit.send(Ok(bytes.slice(skip..skip + count)));
        start += count as u64;
    }
}

#[cfg(test)]
mod tests;

type UploadRegistry = std::collections::HashMap<(String, String), watch::Sender<()>>;

struct UploadRegistration {
    registry: Arc<Mutex<UploadRegistry>>,
    key: Option<(String, String)>,
}

impl Drop for UploadRegistration {
    fn drop(&mut self) {
        if let Some(key) = &self.key {
            self.registry.lock().unwrap().remove(key);
        }
    }
}

async fn cancel_upload(
    State(service): State<Service>,
    jar: CookieJar,
    Path(id): Path<String>,
) -> HttpResult<Json<serde_json::Value>> {
    let (job, owner, _) = service.admit(Some(&jar))?;
    job.check()?;
    let cancelled = service
        .uploads
        .lock()
        .unwrap()
        .get(&(owner.unwrap(), id))
        .is_some_and(|signal| signal.send(()).is_ok());
    Ok(Json(serde_json::json!({"cancelled": cancelled})))
}

#[derive(serde::Deserialize)]
struct UploadQuery {
    relative_path: Option<String>,
    folder_id: Option<String>,
}

async fn multipart_upload(
    State(service): State<Service>,
    jar: CookieJar,
    Query(query): Query<UploadQuery>,
    request: Request,
) -> HttpResult<Response> {
    use axum::extract::{FromRequest, Multipart};
    let (job, owner, _) = service.admit(Some(&jar))?;
    let owner = owner.unwrap();
    let upload_id = request
        .headers()
        .get("X-Upload-Id")
        .and_then(|value| value.to_str().ok())
        .filter(|id| !id.is_empty() && id.len() <= 128)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let key = (owner.clone(), upload_id.to_owned());
    let (signal, mut cancelled) = watch::channel(());
    {
        use std::collections::hash_map::Entry;
        match service.uploads.lock().unwrap().entry(key.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(signal);
            }
            Entry::Occupied(_) => return Err(StatusCode::CONFLICT),
        }
    }
    let mut registration = UploadRegistration {
        registry: service.uploads.clone(),
        key: Some(key),
    };
    let (id, writer) = tokio::select! {
        biased;
        status = job.wait_cancelled() => return Err(status),
        _ = cancelled.changed() => return Err(StatusCode::CONFLICT),
        result = async {
            let mut multipart = Multipart::from_request(request, &()).await.map_err(|_| StatusCode::BAD_REQUEST)?;
            let mut field = multipart.next_field().await.map_err(|_| StatusCode::BAD_REQUEST)?.ok_or(StatusCode::BAD_REQUEST)?;
            if field.name() != Some("files") { return Err(StatusCode::BAD_REQUEST); }
            let path = query.relative_path.as_deref().or_else(|| field.file_name()).ok_or(StatusCode::BAD_REQUEST)?;
            let path = crate::web::gui::validate_relative_upload_path(path).map_err(|_| StatusCode::BAD_REQUEST)?;
            let id = Uuid::new_v4();
            let mut folder_id = query.folder_id.unwrap_or_else(|| crate::metadata::root_folder_id(&owner));
            let worker = job.clone();
            let mut writer = tokio::task::spawn_blocking(move || {
                let (parents, filename) = path.rsplit_once('/').unwrap_or(("", &path));
                if service.files.browse(&owner, Some(&folder_id)).map_err(internal)?.is_none() {
                    return Err(StatusCode::NOT_FOUND);
                }
                for name in parents.split('/').filter(|name| !name.is_empty()) {
                    worker.check()?;
                    let name = crate::web::gui::validate_folder_name(name).map_err(|_| StatusCode::BAD_REQUEST)?;
                    let accounts = service.files.accounts();
                    let folder = match accounts.create_folder(&owner, Some(&folder_id), &name, Some(&worker.mutation())) {
                        Ok(folder) => folder,
                        Err(error) if error.to_string() == "Folder already exists" => accounts
                            .list_child_folders(&owner, Some(&folder_id)).map_err(internal)?
                            .into_iter().find(|folder| folder.name == name).ok_or(StatusCode::CONFLICT)?,
                        Err(error) => return Err(folder_error(error)),
                    };
                    folder_id = folder.id;
                }
                let filename = filename.to_owned();
                let mut writer = service.files.begin_upload(&worker.root, &owner, id, Some(&worker.mutation())).map_err(mutation_error)?;
                let now = crate::metadata::now_secs();
                writer.set_details(crate::key_store::files::FileDetails { filename, folder_id, created_at: now, modified_at: now });
                Ok::<_,StatusCode>(writer)
            }).await.map_err(internal)??;
            while let Some(chunk) = field.chunk().await.map_err(|_| StatusCode::BAD_REQUEST)? {
                let worker = job.clone();
                writer = tokio::task::spawn_blocking(move || {
                    worker.check()?;
                    writer.push(&chunk).map_err(internal)?;
                    worker.upload_progress(&chunk)?;
                    Ok::<_, StatusCode>(writer)
                }).await.map_err(internal)??;
            }
            drop(field);
            if multipart.next_field().await.map_err(|_| StatusCode::BAD_REQUEST)?.is_some() { return Err(StatusCode::BAD_REQUEST); }
            Ok::<_,StatusCode>((id,writer))
        } => result?,
    };
    {
        let mut registry = registration.registry.lock().unwrap();
        if cancelled.has_changed().unwrap_or(true) {
            return Err(StatusCode::CONFLICT);
        }
        registry.remove(registration.key.take().as_ref().unwrap());
        // Keep removal and cancellation ordered before committing publication.
    }
    let size = tokio::task::spawn_blocking(move || {
        writer
            .finish(|| job.cancelled(), Some(&job.mutation()))
            .map_err(|error| job.check().err().unwrap_or_else(|| edit_error(error)))
    })
    .await
    .map_err(internal)??;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"id":id.to_string(),"size":size})),
    )
        .into_response())
}

async fn metadata_job<T: Send + 'static>(
    service: Service,
    jar: CookieJar,
    work: impl FnOnce(&Files, &str, &Mutation<'_>) -> HttpResult<T> + Send + 'static,
) -> HttpResult<T> {
    let (job, owner, _) = service.admit(Some(&jar))?;
    tokio::task::spawn_blocking(move || {
        job.check()?;
        let result = work(&service.files, &owner.unwrap(), &job.mutation());
        drop(job);
        result
    })
    .await
    .map_err(internal)?
}

async fn me(
    State(service): State<Service>,
    jar: CookieJar,
) -> HttpResult<Json<crate::domain::UserInfo>> {
    metadata_job(service, jar, |files, owner, _| {
        let user = files
            .accounts()
            .get_user(owner)
            .map_err(internal)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        Ok(Json(crate::domain::UserInfo::from(&user)))
    })
    .await
}

async fn create_folder(
    State(service): State<Service>,
    jar: CookieJar,
    Json(input): Json<crate::domain::CreateFolderRequest>,
) -> HttpResult<impl IntoResponse> {
    metadata_job(service, jar, move |files, owner, mutation| {
        let name = crate::web::gui::validate_folder_name(&input.name)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if files
            .browse(owner, input.parent_id.as_deref())
            .map_err(internal)?
            .is_none()
        {
            return Err(StatusCode::NOT_FOUND);
        }
        let folder = files
            .accounts()
            .create_folder(owner, input.parent_id.as_deref(), &name, Some(mutation))
            .map_err(folder_error)?;
        Ok((StatusCode::CREATED, Json(folder)))
    })
    .await
}

fn folder_error(error: Box<dyn Error>) -> StatusCode {
    if let Some(status) = mutation_status(&*error) {
        return status;
    }
    match error.to_string().as_str() {
        "Folder already exists" => StatusCode::CONFLICT,
        "Root folder cannot be renamed" | "Root folder cannot be deleted" => {
            StatusCode::BAD_REQUEST
        }
        "Parent folder not found" | "Access denied" => StatusCode::NOT_FOUND,
        _ => internal(error),
    }
}

async fn rename_folder(
    State(service): State<Service>,
    jar: CookieJar,
    Path(id): Path<String>,
    Json(input): Json<crate::domain::RenameFolderRequest>,
) -> HttpResult<impl IntoResponse> {
    metadata_job(service, jar, move |files, owner, mutation| {
        let name = crate::web::gui::validate_folder_name(&input.name)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        files
            .accounts()
            .rename_folder(owner, &id, &name, Some(mutation))
            .map_err(folder_error)?
            .map(Json)
            .ok_or(StatusCode::NOT_FOUND)
    })
    .await
}

#[derive(serde::Deserialize)]
struct DeleteFolderQuery {
    #[serde(default)]
    recursive: bool,
}

async fn delete_folder(
    State(service): State<Service>,
    jar: CookieJar,
    Path(id): Path<String>,
    Query(query): Query<DeleteFolderQuery>,
) -> HttpResult<Response> {
    let (job, owner, _) = service.admit(Some(&jar))?;
    let owner = owner.unwrap();
    tokio::task::spawn_blocking(move || {
        job.check()?;
        let result = if query.recursive {
            service
                .files
                .delete_tree(&owner, &id, || job.cancelled(), Some(&job.mutation()))
        } else {
            service
                .files
                .delete_empty_folder(&owner, &id, Some(&job.mutation()))
        };
        match result {
            Ok(true) => Ok(StatusCode::NO_CONTENT.into_response()),
            Ok(false) => Err(StatusCode::NOT_FOUND),
            Err(error) if error.to_string() == "Folder is not empty" => Ok((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "Folder is not empty"})),
            )
                .into_response()),
            Err(error) => Err(folder_error(error)),
        }
    })
    .await
    .map_err(internal)?
}

fn file_ids(ids: Vec<String>) -> HttpResult<Vec<Uuid>> {
    ids.iter()
        .map(|id| Uuid::parse_str(id).map_err(|_| StatusCode::BAD_REQUEST))
        .collect()
}

fn edit_error(error: Box<dyn Error>) -> StatusCode {
    if let Some(status) = mutation_status(&*error) {
        return status;
    }
    match error.to_string().as_str() {
        "File missing" | "Folder missing" | "Invalid folder owner" => StatusCode::NOT_FOUND,
        "File name already exists" => StatusCode::CONFLICT,
        "Invalid file metadata" => StatusCode::BAD_REQUEST,
        _ => internal(error),
    }
}

async fn move_files(
    State(service): State<Service>,
    jar: CookieJar,
    Json(input): Json<crate::domain::MoveFilesRequest>,
) -> HttpResult<StatusCode> {
    metadata_job(service, jar, move |files, owner, mutation| {
        files
            .edit_files(
                owner,
                &file_ids(input.ids)?,
                Some(&input.folder_id),
                None,
                Some(mutation),
            )
            .map_err(edit_error)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

async fn rename_file(
    State(service): State<Service>,
    jar: CookieJar,
    Path(id): Path<String>,
    Json(input): Json<crate::domain::RenameFolderRequest>,
) -> HttpResult<StatusCode> {
    metadata_job(service, jar, move |files, owner, mutation| {
        files
            .edit_files(
                owner,
                &file_ids(vec![id])?,
                None,
                Some(&input.name),
                Some(mutation),
            )
            .map_err(edit_error)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

async fn bulk_delete(
    State(service): State<Service>,
    jar: CookieJar,
    Json(input): Json<crate::domain::BulkDeleteRequest>,
) -> HttpResult<StatusCode> {
    let (job, owner, _) = service.admit(Some(&jar))?;
    let ids = file_ids(input.ids)?;
    tokio::task::spawn_blocking(move || {
        let owner = owner.unwrap();
        for id in ids {
            job.check()?;
            if !service
                .files
                .delete(&owner, id, || job.cancelled(), Some(&job.mutation()))
                .map_err(|error| job.check().err().unwrap_or_else(|| mutation_error(error)))?
            {
                return Err(StatusCode::NOT_FOUND);
            }
        }
        Ok(StatusCode::NO_CONTENT)
    })
    .await
    .map_err(internal)?
}

async fn storage_usage(
    State(service): State<Service>,
    jar: CookieJar,
) -> HttpResult<Json<serde_json::Value>> {
    metadata_job(service, jar, |files, _, _| {
        let (total, used, available) = files.storage_usage().map_err(internal)?;
        Ok(Json(
            serde_json::json!({"total_bytes":total,"used_bytes":used,"available_bytes":available}),
        ))
    })
    .await
}

mod admin_http;
