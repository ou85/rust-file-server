use super::*;
use crate::{
    domain::LoginRequest,
    key_store::files::Files,
    web::{inline_safe, parse_single_range, secure_file_headers},
};
use axum::{
    Json,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query},
    http::{HeaderMap, HeaderValue, header},
    routing::{post, put},
};
use axum_extra::extract::CookieJar;
use futures::{StreamExt, stream};
use rust_file_server::rfs2_file::{BLOCK, Reader};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone)]
struct Service {
    gate: Arc<Gate>,
    files: Arc<Files>,
    permits: Arc<Semaphore>,
    cookie_name: &'static str,
    cookie_path: &'static str,
}

struct Job {
    root: Arc<SecretKey>,
    cancelled: watch::Receiver<()>,
    _permit: OwnedSemaphorePermit,
}

impl Job {
    fn cancelled(&self) -> bool {
        self.cancelled.has_changed().unwrap_or(true)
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
        .route(file_path, get(download).merge(put(upload)).delete(delete))
        .layer(DefaultBodyLimit::max(8192))
        .with_state(Service {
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

async fn login(State(service): State<Service>, request: Request) -> HttpResult<Response> {
    let (job, _, _) = service.admit(None)?;
    use axum::extract::FromRequest;
    let mut cancel = job.cancelled.clone();
    let Json(LoginRequest { username, password }) = tokio::select! {
        biased;
        _ = cancel.changed() => return Err(StatusCode::SERVICE_UNAVAILABLE),
        result = Json::<LoginRequest>::from_request(request, &()) => result.map_err(|_| StatusCode::BAD_REQUEST)?,
    };
    let password = Zeroizing::new(password);
    let files = service.files.clone();
    let worker = job.clone();
    let user = tokio::task::spawn_blocking(move || {
        let _worker = worker;
        files.login(&username, &password).map_err(internal)
    })
    .await
    .map_err(internal)??
    .ok_or(StatusCode::UNAUTHORIZED)?;
    let state = service.gate.lifecycle.lock().unwrap();
    if state.phase != Phase::Unlocked || job.cancelled() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let token = service.gate.sessions.create(&user).map_err(internal)?;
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
    let mut cancel = job.cancelled.clone();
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
            _ = cancel.changed() => return Err(StatusCode::SERVICE_UNAVAILABLE),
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
    let (job, owner, mut body_cancel) = service.admit(Some(&jar))?;
    let owner = owner.expect("authenticated request has owner");
    let id = Uuid::parse_str(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    let files = service.files.clone();
    let worker = job.clone();
    let (reader, size) = tokio::task::spawn_blocking(move || {
        let result = files.open_file(&worker.root, &owner, id).map_err(internal);
        (result, worker)
    })
    .await
    .map_err(internal)?
    .0?
    .ok_or(StatusCode::NOT_FOUND)?;
    let filename = name.name.as_deref().unwrap_or("file");
    let mime = crate::web::guess_mime(filename);
    let mut response_headers =
        secure_file_headers(&mime, filename, inline_safe(&mime, filename)).map_err(internal)?;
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
    tokio::spawn(produce(reader, job, send, start, end, id));
    let body = stream::unfold(receive, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    })
    .take_until(async move {
        let _ = body_cancel.changed().await;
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
    let mut cancel = job.cancelled.clone();
    while start < end {
        let permit = tokio::select! {
            biased;
            _ = cancel.changed() => return,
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
