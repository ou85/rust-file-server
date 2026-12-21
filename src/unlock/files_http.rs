use super::*;
use crate::{
    domain::{ChangePasswordRequest, LoginRequest},
    key_store::files::Files,
    web::{inline_safe, parse_single_range, secure_file_headers},
};
use axum::{
    Json,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query},
    http::{HeaderMap, HeaderValue, header},
    response::Html,
    routing::{get, post, put},
};
use axum_extra::extract::CookieJar;
use futures::{StreamExt, stream};
use rust_file_server::rfs2_file::{BLOCK, Reader};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone)]
struct Service {
    account_lock: Arc<Mutex<()>>,
    account_operations: Arc<Mutex<std::collections::HashMap<String, watch::Sender<()>>>>,
    uploads: Arc<Mutex<UploadRegistry>>,
    gate: Arc<Gate>,
    files: Arc<Files>,
    permits: Arc<Semaphore>,
    cookie_name: &'static str,
    cookie_path: &'static str,
}

struct Job {
    root: Arc<SecretKey>,
    cancelled: watch::Receiver<()>,
    account_cancelled: Option<watch::Receiver<()>>,
    _permit: OwnedSemaphorePermit,
}

impl Job {
    fn cancelled(&self) -> bool {
        self.cancelled.has_changed().unwrap_or(true)
            || self
                .account_cancelled
                .as_ref()
                .is_some_and(|signal| signal.has_changed().unwrap_or(true))
    }

    async fn wait_cancelled(&self) {
        let mut global = self.cancelled.clone();
        wait_for_cancel(&mut global, self.account_cancelled.clone()).await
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

impl Service {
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
        let owner = match jar {
            Some(jar) => {
                let session = jar
                    .get(self.cookie_name)
                    .and_then(|cookie| self.gate.sessions.get(cookie.value()))
                    .ok_or(StatusCode::UNAUTHORIZED)?;
                if session.role != crate::domain::UserRole::User {
                    return Err(StatusCode::FORBIDDEN);
                }
                if session.password_change_required {
                    return Err(StatusCode::FORBIDDEN);
                }
                Some(session.user_id)
            }
            None => None,
        };
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        Ok((
            Arc::new(Job {
                root: root.clone(),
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
    file_routes(gate, files, true)
}

pub(super) fn file_routes(gate: Arc<Gate>, files: Arc<Files>, experimental: bool) -> Router {
    let (login_path, file_path) = if experimental {
        ("/experimental/login", "/experimental/files/{id}")
    } else {
        ("/login", "/files/{id}")
    };
    Router::new()
        .route(login_path, post(login))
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
        .layer(DefaultBodyLimit::max(8192))
        .with_state(Service {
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
            permits: Arc::new(Semaphore::new(16)),
        })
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
        .and_then(|cookie| service.gate.sessions.get(cookie.value()))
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
            Html(include_str!("../../assets/ui.html")).into_response()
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
        if job.cancelled() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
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
        Some(session) if session.password_change_required => {
            Html(include_str!("../../assets/change_password.html")).into_response()
        }
        Some(_) => axum::response::Redirect::to("/").into_response(),
        None => axum::response::Redirect::to("/login").into_response(),
    }
}

fn locked_page() -> Response {
    Html("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>RSFS · Locked</title><main><h1>Storage is Locked</h1><p>Unlock storage using the local control socket.</p></main></html>").into_response()
}

async fn logout(State(service): State<Service>, jar: CookieJar) -> Response {
    if let Some(cookie) = jar.get(service.cookie_name) {
        service.gate.sessions.remove(cookie.value());
    }
    let cookie = HeaderValue::from_str(&format!(
        "{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
        service.cookie_name
    ))
    .unwrap();
    (StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response()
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
    let old_token = jar
        .get(service.cookie_name)
        .ok_or(StatusCode::UNAUTHORIZED)?
        .value()
        .to_owned();
    let token = tokio::task::spawn_blocking(move || {
        let _accounts = worker.account_lock.lock().unwrap();
        if lease.has_changed().unwrap_or(true) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if worker.gate.sessions.get(&old_token).is_none() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let updated = worker
            .files
            .change_password(&current.user_id, current.auth_version, &hash)
            .map_err(internal)?;
        let state = worker.gate.lifecycle.lock().unwrap();
        if state.phase != Phase::Unlocked || lease.has_changed().unwrap_or(true) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        worker.gate.sessions.revoke_user(&updated.id);
        worker.gate.sessions.create(&updated).map_err(internal)
    })
    .await
    .map_err(internal)??;
    let cookie = HeaderValue::from_str(&format!(
        "{}={token}; Path=/; HttpOnly; SameSite=Strict",
        service.cookie_name
    ))
    .map_err(internal)?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response())
}

async fn login(State(service): State<Service>, request: Request) -> HttpResult<Response> {
    let (job, _, _) = service.admit(None)?;
    use axum::extract::FromRequest;
    let Json(LoginRequest { username, password }) = tokio::select! {
        biased;
        _ = job.wait_cancelled() => return Err(StatusCode::SERVICE_UNAVAILABLE),
        result = Json::<LoginRequest>::from_request(request, &()) => result.map_err(|_| StatusCode::BAD_REQUEST)?,
    };
    let password = Zeroizing::new(password);
    let worker = service.clone();
    let token = tokio::task::spawn_blocking(move || {
        let user = worker
            .files
            .login(&username, &password)
            .map_err(internal)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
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
        if state.phase != Phase::Unlocked || job.cancelled() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        worker.gate.sessions.create(&current).map_err(internal)
    })
    .await
    .map_err(internal)??;
    let cookie = HeaderValue::from_str(&format!(
        "{}={token}; Path={}; HttpOnly; SameSite=Strict",
        service.cookie_name, service.cookie_path
    ))
    .map_err(internal)?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response())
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
            .begin_upload(&worker.root, &owner, id)
            .map_err(internal);
        // Keep admission alive even if dropping the HTTP future detaches this task.
        (result, worker)
    })
    .await
    .map_err(internal)?
    .0?;
    loop {
        let bytes = tokio::select! {
            biased;
            _ = job.wait_cancelled() => return Err(StatusCode::SERVICE_UNAVAILABLE),
            item = body.next() => match item {
                Some(Ok(bytes)) => bytes,
                Some(Err(_)) => return Err(StatusCode::BAD_REQUEST),
                None => break,
            },
        };
        let worker = job.clone();
        writer = tokio::task::spawn_blocking(move || {
            let _worker = worker;
            writer.push(&bytes).map_err(internal)?;
            Ok::<_, StatusCode>(writer)
        })
        .await
        .map_err(internal)??;
    }
    let size = tokio::task::spawn_blocking(move || {
        writer.finish(|| job.cancelled()).map_err(|error| {
            if job.cancelled() {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                internal(error)
            }
        })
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
            .delete(&owner, id, || job.cancelled())
            .map_err(|error| {
                if job.cancelled() {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    internal(error)
                }
            })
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
    if job.cancelled() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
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
    tokio::spawn(produce(reader, job, send, start, end, id));
    let body = stream::unfold(receive, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    })
    .take_until(async move {
        wait_for_cancel(&mut body_cancel, account_cancel).await;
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
    let (_job, owner, _) = service.admit(Some(&jar))?;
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
        _ = job.wait_cancelled() => return Err(StatusCode::SERVICE_UNAVAILABLE),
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
                    if worker.cancelled() { return Err(StatusCode::SERVICE_UNAVAILABLE); }
                    let name = crate::web::gui::validate_folder_name(name).map_err(|_| StatusCode::BAD_REQUEST)?;
                    let accounts = service.files.accounts();
                    let folder = match accounts.create_folder(&owner, Some(&folder_id), &name) {
                        Ok(folder) => folder,
                        Err(error) if error.to_string() == "Folder already exists" => accounts
                            .list_child_folders(&owner, Some(&folder_id)).map_err(internal)?
                            .into_iter().find(|folder| folder.name == name).ok_or(StatusCode::CONFLICT)?,
                        Err(error) => return Err(folder_error(error)),
                    };
                    folder_id = folder.id;
                }
                let filename = filename.to_owned();
                let mut writer = service.files.begin_upload(&worker.root, &owner, id).map_err(internal)?;
                let now = crate::metadata::now_secs();
                writer.set_details(crate::key_store::files::FileDetails { filename, folder_id, created_at: now, modified_at: now });
                Ok::<_,StatusCode>(writer)
            }).await.map_err(internal)??;
            while let Some(chunk) = field.chunk().await.map_err(|_| StatusCode::BAD_REQUEST)? {
                let worker = job.clone();
                writer = tokio::task::spawn_blocking(move || {
                    let _worker = worker;
                    writer.push(&chunk).map_err(internal)?;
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
        writer.finish(|| job.cancelled()).map_err(|error| {
            if job.cancelled() {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                edit_error(error)
            }
        })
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
    work: impl FnOnce(&Files, &str) -> HttpResult<T> + Send + 'static,
) -> HttpResult<T> {
    let (job, owner, _) = service.admit(Some(&jar))?;
    tokio::task::spawn_blocking(move || {
        if job.cancelled() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let result = work(&service.files, &owner.unwrap());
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
    metadata_job(service, jar, |files, owner| {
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
    metadata_job(service, jar, move |files, owner| {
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
            .create_folder(owner, input.parent_id.as_deref(), &name)
            .map_err(folder_error)?;
        Ok((StatusCode::CREATED, Json(folder)))
    })
    .await
}

fn folder_error(error: Box<dyn Error>) -> StatusCode {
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
    metadata_job(service, jar, move |files, owner| {
        let name = crate::web::gui::validate_folder_name(&input.name)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        files
            .accounts()
            .rename_folder(owner, &id, &name)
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
        if job.cancelled() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let result = if query.recursive {
            service.files.delete_tree(&owner, &id, || job.cancelled())
        } else {
            service.files.delete_empty_folder(&owner, &id)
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
    metadata_job(service, jar, move |files, owner| {
        files
            .edit_files(owner, &file_ids(input.ids)?, Some(&input.folder_id), None)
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
    metadata_job(service, jar, move |files, owner| {
        files
            .edit_files(owner, &file_ids(vec![id])?, None, Some(&input.name))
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
            if job.cancelled() {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            if !service
                .files
                .delete(&owner, id, || job.cancelled())
                .map_err(internal)?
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
    metadata_job(service, jar, |files, _| {
        let (total, used, available) = files.storage_usage().map_err(internal)?;
        Ok(Json(
            serde_json::json!({"total_bytes":total,"used_bytes":used,"available_bytes":available}),
        ))
    })
    .await
}

mod admin_http;
