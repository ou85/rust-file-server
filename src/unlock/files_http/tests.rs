use super::*;
use axum::{body::to_bytes, http::Method};
use rust_file_server::rfs2_keys::Profile;
use tower::ServiceExt;

#[tokio::test]
async fn production_browser_lists_owned_metadata_and_respects_lock() {
    use crate::domain::UserRole;
    use crate::key_store::files::FileDetails;
    let data = std::env::temp_dir().join(format!("rfs2-browse-{}", Uuid::new_v4()));
    let master = b"synthetic browser master password";
    let hash = crate::auth::hash_password("synthetic-browser-password").unwrap();
    crate::key_store::init_fixture(&data, master, Profile::STANDARD, Some(&hash)).unwrap();
    let fixture = Fixture::open(&data).unwrap();
    let owner =
        fixture.add_login_test_account(master, "browser-owner", &hash, UserRole::User, true);
    let other =
        fixture.add_login_test_account(master, "browser-other", &hash, UserRole::User, true);
    let child = fixture
        .accounts()
        .create_folder(&owner.id, None, "Documents", None)
        .unwrap();
    let other_root = crate::metadata::root_folder_id(&other.id);
    let (files, fixture) = Files::start(fixture, true).unwrap();
    let files = Arc::new(files);
    let key = fixture.unlock_key(master).unwrap();
    for (name, size) in [("zeta.txt", 1), ("alpha.txt", 2)] {
        let mut upload = files
            .begin_upload(&key, &owner.id, Uuid::new_v4(), None)
            .unwrap();
        upload.set_details(FileDetails {
            filename: name.into(),
            folder_id: child.id.clone(),
            created_at: 1,
            modified_at: 2,
        });
        upload.push(&vec![b'x'; size]).unwrap();
        upload.finish(|| false, None).unwrap();
    }
    let unnamed = Uuid::new_v4();
    files
        .begin_upload(&key, &owner.id, unnamed, None)
        .unwrap()
        .finish(|| false, None)
        .unwrap();
    let gate = Arc::new(Gate::new());
    let app =
        runtime_router(gate.clone(), false).merge(file_routes(gate.clone(), files, false, None));
    assert_eq!(
        request(app.clone(), "GET", "/files", None, None, Body::empty())
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(key)));
    assert_eq!(
        request(app.clone(), "GET", "/files", None, None, Body::empty())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let login = request(
        app.clone(),
        "POST",
        "/login",
        None,
        None,
        Body::from(r#"{"username":"browser-owner","password":"synthetic-browser-password"}"#),
    )
    .await;
    let cookie = BrowserSession::from_response(&login);
    let page = request(app.clone(), "GET", "/", &cookie, None, Body::empty()).await;
    assert!(
        std::str::from_utf8(&to_bytes(page.into_body(), 200_000).await.unwrap())
            .unwrap()
            .contains("folderBreadcrumbs")
    );
    let root = request(app.clone(), "GET", "/folders", &cookie, None, Body::empty()).await;
    let json: serde_json::Value =
        serde_json::from_slice(&to_bytes(root.into_body(), 10000).await.unwrap()).unwrap();
    assert_eq!(json["folders"][0]["id"], child.id);
    let response = request(
        app.clone(),
        "GET",
        &format!("/files?folder_id={}&sort=name-asc", child.id),
        &cookie,
        None,
        Body::empty(),
    )
    .await;
    let json: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 10000).await.unwrap()).unwrap();
    assert_eq!(json["total"], 2);
    assert_eq!(json["files"][0]["filename"], "alpha.txt");
    assert_eq!(json["files"][1]["filename"], "zeta.txt");
    assert_eq!(
        request(
            app.clone(),
            "GET",
            &format!("/folders?parent_id={other_root}"),
            &cookie,
            None,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    let (started, ready) = tokio::sync::oneshot::channel();
    let files_at_root = request(app.clone(), "GET", "/files", &cookie, None, Body::empty()).await;
    let root_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(files_at_root.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(root_json["files"][0]["filename"], unnamed.to_string());
    let stalled = stream::once(async move {
        let _ = started.send(());
        Ok::<_, io::Error>(Bytes::from_static(b"--cancel-boundary\r\nContent-Disposition: form-data; name=\"files\"; filename=\"cancel.mp4\"\r\n\r\nunfinished"))
    }).chain(stream::pending());
    let upload_request = browser(
        Request::post(format!("/files/upload?folder_id={}", child.id)),
        Some(&cookie),
    )
    .header(
        header::CONTENT_TYPE,
        "multipart/form-data; boundary=cancel-boundary",
    )
    .header("X-Upload-Id", "cancel-test")
    .body(Body::from_stream(stalled))
    .unwrap();
    let pending = tokio::spawn(app.clone().oneshot(upload_request));
    ready.await.unwrap();
    let cancelled = request(
        app.clone(),
        "POST",
        "/uploads/cancel-test/cancel",
        &cookie,
        None,
        Body::empty(),
    )
    .await;
    assert_eq!(
        &to_bytes(cancelled.into_body(), 64).await.unwrap()[..],
        br#"{"cancelled":true}"#
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), pending)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    let upload = |name: &'static str| {
        let app = app.clone();
        let cookie = cookie.clone();
        let path = format!("/files/upload?folder_id={}&relative_path={name}", child.id);
        async move {
            let body = "--test-boundary\r\nContent-Disposition: form-data; name=\"files\"; filename=\"sample.mp4\"\r\n\r\n0123456789\r\n--test-boundary--\r\n";
            let request = browser(Request::post(path), Some(&cookie))
                .header(
                    header::CONTENT_TYPE,
                    "multipart/form-data; boundary=test-boundary",
                )
                .header("X-Upload-Id", name)
                .body(Body::from(body))
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
            let json: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            json["id"].as_str().unwrap().to_owned()
        }
    };
    let (one, two) = tokio::join!(upload("one.mp4"), upload("two.mp4"));
    let renamed = browser(Request::put(format!("/files/{one}/rename")), Some(&cookie))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"name":"renamed.mp4"}"#))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(renamed).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    let moved = browser(Request::post("/files/move"), Some(&cookie))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({"ids":[unnamed.to_string()],"folder_id":child.id}).to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(moved).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    let get_range = |id: String| {
        let app = app.clone();
        let cookie = cookie.clone();
        async move {
            let response = request(
                app,
                "GET",
                &format!("/files/{id}/stream"),
                &cookie,
                Some("bytes=2-4"),
                Body::empty(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
            assert_eq!(
                &to_bytes(response.into_body(), 4096).await.unwrap()[..],
                b"234"
            );
        }
    };
    tokio::join!(get_range(one.clone()), get_range(two));
    let deleted = request(
        app.clone(),
        "DELETE",
        &format!("/folders/{}?recursive=true", child.id),
        &cookie,
        None,
        Body::empty(),
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        request(
            app.clone(),
            "GET",
            &format!("/files/{one}/download"),
            &cookie,
            None,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert!(gate.close(false).await.unwrap());
    assert_eq!(
        request(app.clone(), "GET", "/folders", &cookie, None, Body::empty())
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(app);
    drop(fixture);
    fs::remove_dir_all(data).unwrap();
}

#[derive(Clone)]
struct BrowserSession {
    cookie: String,
    csrf: String,
}

impl BrowserSession {
    fn from_response(response: &Response) -> Self {
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        Self {
            cookie: response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned(),
            csrf: response.headers()[csrf::TOKEN_HEADER]
                .to_str()
                .unwrap()
                .to_owned(),
        }
    }
}

fn browser(
    builder: axum::http::request::Builder,
    session: Option<&BrowserSession>,
) -> axum::http::request::Builder {
    let builder = builder
        .header(header::HOST, "localhost:3000")
        .header(header::ORIGIN, "http://localhost:3000");
    if let Some(session) = session {
        builder
            .header(header::COOKIE, &session.cookie)
            .header(csrf::TOKEN_HEADER, &session.csrf)
    } else {
        builder
    }
}

async fn request<'a>(
    app: Router,
    method: &str,
    path: &str,
    cookie: impl Into<Option<&'a BrowserSession>>,
    range: Option<&str>,
    body: Body,
) -> Response {
    let mut request = browser(Request::builder().method(method).uri(path), cookie.into());
    if let Some(range) = range {
        request = request.header(header::RANGE, range);
    }
    if matches!(path, "/experimental/login" | "/login" | "/change-password") {
        request = request
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))));
    }
    app.oneshot(request.body(body).unwrap()).await.unwrap()
}

#[tokio::test]
async fn ranges_parallel_transfers_and_lock_invalidate_fixture_sessions() {
    let data = std::env::temp_dir().join(format!("rfs2-http-{}", Uuid::new_v4()));
    let master = b"RFS2 test master password";
    let hash = crate::auth::hash_password("fixture-http-password").unwrap();
    crate::key_store::init_fixture(&data, master, Profile::STANDARD, Some(&hash)).unwrap();
    let (files, fixture) = Files::start(Fixture::open(&data).unwrap(), true).unwrap();
    let gate = Arc::new(Gate::new());
    let app = router(gate.clone()).merge(routes(gate.clone(), Arc::new(files)));
    let path = format!("/experimental/files/{}", Uuid::new_v4());
    assert_eq!(
        request(app.clone(), "PUT", &path, None, None, Body::empty())
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(fixture.unlock_key(master).unwrap())));
    let login = request(
        app.clone(),
        "POST",
        "/experimental/login",
        None,
        None,
        Body::from(r#"{"username":"synthetic-active","password":"fixture-http-password"}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = BrowserSession::from_response(&login);
    let input = Bytes::from(
        (0..3 * BLOCK + 3)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>(),
    );
    let mut paths = vec![path];
    for _ in 1..16 {
        paths.push(format!("/experimental/files/{}", Uuid::new_v4()));
    }
    for path in &paths {
        let put = request(
            app.clone(),
            "PUT",
            path,
            &cookie,
            None,
            Body::from(input.clone()),
        )
        .await;
        assert_eq!(put.status(), StatusCode::CREATED);
    }
    for n in [1, 4, 8, 16] {
        let mut pending = tokio::task::JoinSet::new();
        for path in &paths[..n] {
            let app = app.clone();
            let path = path.clone();
            let cookie = cookie.clone();
            let input = input.clone();
            pending.spawn(async move {
                let res = request(app, "GET", &path, &cookie, None, Body::empty()).await;
                assert_eq!(res.status(), StatusCode::OK);
                assert_eq!(to_bytes(res.into_body(), input.len()).await.unwrap(), input);
            });
        }
        while let Some(result) = pending.join_next().await {
            result.unwrap();
        }
    }
    for a in [BLOCK - 2, BLOCK, 2 * BLOCK - 1]
        .into_iter()
        .chain((0..35).map(|i| (i * 257811 + 29) % (input.len() - 4)))
    {
        let range = format!("bytes={a}-{}", a + 3);
        let res = request(
            app.clone(),
            "GET",
            &paths[0],
            &cookie,
            Some(&range),
            Body::empty(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            res.headers()[header::CONTENT_RANGE],
            format!("bytes {a}-{}/{}", a + 3, input.len())
        );
        assert_eq!(res.headers()[header::CONTENT_LENGTH], "4");
        assert_eq!(
            to_bytes(res.into_body(), 4).await.unwrap(),
            input.slice(a..a + 4)
        );
    }
    let res = request(
        app.clone(),
        "GET",
        &paths[0],
        &cookie,
        Some("bytes=99999999-"),
        Body::empty(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        res.headers()[header::CONTENT_RANGE],
        format!("bytes */{}", input.len())
    );
    // Deletion hides the current revision while an already open download
    // continues reading its immutable descriptor.
    let remove = paths.last().unwrap();
    let reading = request(app.clone(), "GET", remove, &cookie, None, Body::empty()).await;
    assert_eq!(reading.status(), StatusCode::OK);
    assert_eq!(
        request(app.clone(), "DELETE", remove, &cookie, None, Body::empty())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(app.clone(), "GET", remove, &cookie, None, Body::empty())
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        to_bytes(reading.into_body(), input.len()).await.unwrap(),
        input
    );

    // Abandon a body that has not been polled, then hold another one across lock.
    drop(request(app.clone(), "GET", &paths[0], &cookie, None, Body::empty()).await);
    let slow = request(app.clone(), "GET", &paths[1], &cookie, None, Body::empty()).await;
    assert_eq!(slow.status(), StatusCode::OK);
    assert!(
        tokio::time::timeout(Duration::from_secs(3), gate.close(false))
            .await
            .unwrap()
            .unwrap()
    );
    assert!(
        to_bytes(slow.into_body(), input.len())
            .await
            .unwrap()
            .is_empty()
    );
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(fixture.unlock_key(master).unwrap())));
    assert_eq!(
        request(app.clone(), "GET", &paths[0], &cookie, None, Body::empty())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    drop(app);
    drop(fixture);
    std::fs::remove_dir_all(data).unwrap();
}

#[tokio::test]
async fn production_runtime_keeps_fixture_routes_unreachable() {
    let data = std::env::temp_dir().join(format!("rfs039-http-{}", Uuid::new_v4()));
    let master = b"RFS039 test master password";
    let hash = crate::auth::hash_password("fixture-http-password").unwrap();
    crate::key_store::init_fixture(&data, master, Profile::STANDARD, Some(&hash)).unwrap();
    assert!(Fixture::open_runtime(&data).is_err());
    assert!(!data.join("rfs2-blobs").exists());
    drop(Files::start(Fixture::open(&data).unwrap(), true).unwrap());
    let (files, fixture) = Files::start(Fixture::open_runtime(&data).unwrap(), false).unwrap();
    let gate = Arc::new(Gate::new());
    let app = runtime_router(gate.clone(), false).merge(file_routes(
        gate.clone(),
        Arc::new(files),
        false,
        None,
    ));
    async fn status(app: &Router, method: &str, path: &str) -> StatusCode {
        request(app.clone(), method, path, None, None, Body::empty())
            .await
            .status()
    }
    assert_eq!(status(&app, "GET", "/health").await, StatusCode::NO_CONTENT);
    assert_eq!(
        status(&app, "GET", "/ready").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        status(&app, "POST", "/login").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let locked = request(app.clone(), "GET", "/", None, None, Body::empty()).await;
    assert_eq!(locked.status(), StatusCode::OK);
    assert!(
        std::str::from_utf8(&to_bytes(locked.into_body(), 2048).await.unwrap())
            .unwrap()
            .contains("Storage is Locked")
    );
    assert_eq!(
        status(&app, "GET", "/experimental/probe").await,
        StatusCode::NOT_FOUND
    );
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(fixture.unlock_key(master).unwrap())));
    assert_eq!(status(&app, "GET", "/ready").await, StatusCode::NO_CONTENT);
    assert_eq!(
        status(&app, "GET", "/experimental/probe").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        status(&app, "POST", "/experimental/login").await,
        StatusCode::NOT_FOUND
    );
    let id = Uuid::new_v4();
    let path = format!("/files/{id}");
    assert_eq!(
        status(&app, "GET", &format!("/experimental/files/{id}")).await,
        StatusCode::NOT_FOUND
    );
    let login = request(
        app.clone(),
        "POST",
        "/login",
        None,
        None,
        Body::from(r#"{"username":"synthetic-active","password":"fixture-http-password"}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let header = login.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(header.contains("; Path=/;"));
    assert!(!header.contains("; Secure"));
    let cookie = &BrowserSession::from_response(&login);
    assert_eq!(
        request(app.clone(), "PUT", &path, cookie, None, Body::from("RFS2"))
            .await
            .status(),
        StatusCode::CREATED
    );
    let response = request(
        app.clone(),
        "GET",
        &path,
        cookie,
        Some("bytes=1-2"),
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(&to_bytes(response.into_body(), 4).await.unwrap()[..], b"FS");
    assert!(gate.close(false).await.unwrap());
    assert_eq!(
        status(&app, "GET", "/ready").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(app);
    drop(fixture);
    fs::remove_dir_all(data).unwrap();
}

#[tokio::test]
async fn production_login_and_file_access_enforce_account_boundaries() {
    use crate::domain::UserRole;
    let data = std::env::temp_dir().join(format!("rfs2-access-{}", Uuid::new_v4()));
    let master = b"synthetic access test master password";
    let password = "fixture-http-password";
    let hash = crate::auth::hash_password(password).unwrap();
    crate::key_store::init_fixture(&data, master, Profile::STANDARD, Some(&hash)).unwrap();
    let fixture = Fixture::open(&data).unwrap();
    let other_account =
        fixture.add_login_test_account(master, "other-user", &hash, UserRole::User, true);
    fixture.add_login_test_account(master, "disabled-user", &hash, UserRole::User, false);
    fixture.add_login_test_account(master, "admin-user", &hash, UserRole::Admin, true);
    let mut changing =
        fixture.add_login_test_account(master, "change-required", &hash, UserRole::User, true);
    changing.password_change_required = true;
    fixture
        .accounts()
        .update_account(&mut changing, None)
        .unwrap();
    let mut pending =
        fixture.add_login_test_account(master, "pending-user", &hash, UserRole::User, true);
    pending.deletion_pending = true;
    fixture
        .accounts()
        .update_account(&mut pending, None)
        .unwrap();
    let accounts = fixture.accounts();
    let active_account = accounts
        .get_user_by_username("synthetic-active")
        .unwrap()
        .unwrap();
    assert!(
        accounts
            .rename_user(&other_account.id, &active_account.username, None)
            .is_err()
    );
    let renamed = accounts
        .rename_user(&other_account.id, "second-user", None)
        .unwrap()
        .unwrap();
    assert_eq!(renamed.encrypted_data_key, other_account.encrypted_data_key);
    assert_eq!(renamed.auth_version, other_account.auth_version);
    let public = serde_json::to_value(crate::domain::UserInfo::from(&renamed)).unwrap();
    assert!(public.get("encrypted_data_key").is_none());
    assert!(public.get("password_hash").is_none());
    let root = accounts.ensure_root_folder(&active_account.id).unwrap();
    let folder = accounts
        .create_folder(&active_account.id, Some(&root.id), "private", None)
        .unwrap();
    assert!(
        accounts
            .create_folder(&other_account.id, Some(&folder.id), "foreign", None)
            .is_err()
    );
    assert!(
        accounts
            .rename_folder(&other_account.id, &folder.id, "foreign", None)
            .is_err()
    );
    assert!(
        accounts
            .list_child_folders(&other_account.id, Some(&root.id))
            .unwrap()
            .is_empty()
    );
    drop(Files::start(fixture, true).unwrap());

    let (files, fixture) = Files::start(Fixture::open_runtime(&data).unwrap(), false).unwrap();
    let gate = Arc::new(Gate::new());
    let app = runtime_router(gate.clone(), false).merge(file_routes(
        gate.clone(),
        Arc::new(files),
        false,
        None,
    ));
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(fixture.unlock_key(master).unwrap())));

    async fn login(app: &Router, username: &str, password: &str) -> Response {
        request(
            app.clone(),
            "POST",
            "/login",
            None,
            None,
            Body::from(serde_json::json!({"username": username, "password": password}).to_string()),
        )
        .await
    }
    for (username, attempt) in [
        ("synthetic-active", "incorrect"),
        ("missing-user", password),
        ("disabled-user", password),
        ("pending-user", password),
        ("admin-user", password),
    ] {
        let response = login(&app, username, attempt).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{username}");
        assert!(response.headers().get(header::SET_COOKIE).is_none());
    }
    let invalid = request(app.clone(), "POST", "/login", None, None, Body::from("{")).await;
    assert!(invalid.status().is_client_error());
    assert!(invalid.headers().get(header::SET_COOKIE).is_none());
    fn cookie(response: &Response) -> BrowserSession {
        BrowserSession::from_response(response)
    }
    let owner_login = login(&app, "synthetic-active", password).await;
    let other_login = login(&app, "second-user", password).await;
    let owner = &cookie(&owner_login);
    let other = &cookie(&other_login);

    let forced = login(&app, "change-required", password).await;
    let forced_cookie = &cookie(&forced);
    assert_eq!(
        request(
            app.clone(),
            "GET",
            "/files/not-a-uuid",
            forced_cookie,
            None,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            app.clone(),
            "GET",
            "/change-password",
            forced_cookie,
            None,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::OK
    );
    let changed = request(
        app.clone(),
        "POST",
        "/change-password",
        forced_cookie,
        None,
        Body::from(r#"{"password":"replacement-password","confirmation":"replacement-password"}"#),
    )
    .await;
    assert_eq!(changed.status(), StatusCode::NO_CONTENT);
    let refreshed = &cookie(&changed);
    assert_eq!(
        request(app.clone(), "GET", "/", refreshed, None, Body::empty())
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        login(&app, "change-required", password).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login(&app, "change-required", "replacement-password")
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let path = format!("/files/{}", Uuid::new_v4());
    let content = "private RFS2 bytes";
    assert_eq!(
        request(app.clone(), "PUT", &path, owner, None, Body::from(content))
            .await
            .status(),
        StatusCode::CREATED
    );
    for method in ["GET", "DELETE"] {
        let anonymous = request(app.clone(), method, &path, None, None, Body::empty()).await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        let forbidden = request(app.clone(), method, &path, other, None, Body::empty()).await;
        assert_eq!(forbidden.status(), StatusCode::NOT_FOUND);
    }
    assert!(
        !request(
            app.clone(),
            "PUT",
            &path,
            other,
            None,
            Body::from("substitute")
        )
        .await
        .status()
        .is_success()
    );
    let response = request(app.clone(), "GET", &path, owner, None, Body::empty()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        &to_bytes(response.into_body(), 64).await.unwrap()[..],
        content.as_bytes()
    );
    assert_eq!(
        request(app.clone(), "DELETE", &path, owner, None, Body::empty())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(app.clone(), "GET", &path, owner, None, Body::empty())
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let interrupted_path = format!("/files/{}", Uuid::new_v4());
    let stream = stream::once(async { Ok::<_, io::Error>(Bytes::from_static(b"unfinished")) })
        .chain(stream::pending());
    let interrupted = tokio::spawn({
        let app = app.clone();
        let path = interrupted_path.clone();
        let owner = owner.to_owned();
        async move { request(app, "PUT", &path, &owner, None, Body::from_stream(stream)).await }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let mut entries = tokio::fs::read_dir(data.join("rfs2-partial"))
                .await
                .unwrap();
            if entries.next_entry().await.unwrap().is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(gate.close(false).await.unwrap());
    assert_eq!(
        interrupted.await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(fixture.unlock_key(master).unwrap())));
    assert_eq!(
        request(
            app.clone(),
            "GET",
            &interrupted_path,
            owner,
            None,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let new_login = login(&app, "synthetic-active", password).await;
    assert_eq!(
        request(
            app.clone(),
            "GET",
            &interrupted_path,
            &cookie(&new_login),
            None,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    drop(app);
    drop(fixture);
    fs::remove_dir_all(data).unwrap();
}

#[tokio::test]
async fn production_admin_manages_accounts_and_enforces_authorization() {
    let root = std::env::temp_dir().join(format!("rfs-admin-{}", Uuid::new_v4()));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let data = root.join("data");
    let master = b"synthetic administrator master password";
    crate::key_store::initialization::Initializer::open(&data, false)
        .unwrap()
        .initialize(
            master,
            "operator",
            crate::auth::hash_password("operator-password").unwrap(),
        )
        .unwrap();
    let (files, fixture) = Files::start(Fixture::open_runtime(&data).unwrap(), false).unwrap();
    let files = Arc::new(files);
    let gate = Arc::new(Gate::new());
    let app = runtime_router(gate.clone(), false).merge(file_routes(
        gate.clone(),
        files.clone(),
        false,
        None,
    ));
    let send = |method: &'static str,
                path: String,
                cookie: Option<BrowserSession>,
                json: serde_json::Value| {
        let app = app.clone();
        async move {
            app.oneshot(
                browser(Request::builder().method(method).uri(path), cookie.as_ref())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };
    assert_eq!(
        send("GET", "/admin/users".into(), None, serde_json::Value::Null)
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(fixture.unlock_key(master).unwrap())));
    let login = |name: &str, password: &str| {
        send(
            "POST",
            "/login".into(),
            None,
            serde_json::json!({"username":name,"password":password}),
        )
    };
    let cookie = |response: Response| Some(BrowserSession::from_response(&response));
    let admin = cookie(login("operator", "operator-password").await);
    let call = |method, path: &str, json| send(method, path.into(), admin.clone(), json);
    assert_eq!(
        call("GET", "/admin", serde_json::Value::Null)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        call(
            "POST",
            "/admin/users",
            serde_json::json!({"username":"reader","password":"temporary-password"})
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    let list = call("GET", "/admin/users", serde_json::Value::Null).await;
    let list: Vec<serde_json::Value> =
        serde_json::from_slice(&to_bytes(list.into_body(), 8192).await.unwrap()).unwrap();
    let user = list.iter().find(|u| u["username"] == "reader").unwrap();
    let id = user["id"].as_str().unwrap();
    assert_eq!(user["total_bytes"], 0);
    assert!(user.get("encrypted_data_key").is_none());
    let endpoint = format!("/admin/users/{id}");
    let admin_id = list.iter().find(|u| u["current"] == true).unwrap()["id"]
        .as_str()
        .unwrap();
    assert_eq!(
        call(
            "PATCH",
            &format!("/admin/users/{admin_id}"),
            serde_json::json!({"role":"user"})
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    let restricted = cookie(login("reader", "temporary-password").await);
    let reader = cookie(
        send(
            "POST",
            "/change-password".into(),
            restricted,
            serde_json::json!({"password":"personal-password","confirmation":"personal-password"}),
        )
        .await,
    );
    assert_eq!(
        send(
            "GET",
            "/admin/users".into(),
            reader.clone(),
            serde_json::Value::Null
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let file_id = Uuid::new_v4();
    assert_eq!(
        request(
            app.clone(),
            "PUT",
            &format!("/files/{file_id}"),
            &reader,
            None,
            Body::from("owned")
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let stats = call("GET", "/admin/users", serde_json::Value::Null).await;
    let stats: Vec<serde_json::Value> =
        serde_json::from_slice(&to_bytes(stats.into_body(), 8192).await.unwrap()).unwrap();
    let stats = stats.iter().find(|row| row["id"] == id).unwrap();
    assert_eq!(stats["file_count"], 1);
    assert_eq!(stats["total_bytes"], 5);
    assert_eq!(
        call(
            "PUT",
            &format!("{endpoint}/name"),
            serde_json::json!({"username":"renamed"})
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call("PATCH", &endpoint, serde_json::json!({"active":false}))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send("GET", "/files".into(), reader, serde_json::Value::Null)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login("renamed", "personal-password").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call("PATCH", &endpoint, serde_json::json!({"active":true}))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(
            "PATCH",
            &endpoint,
            serde_json::json!({"password":"replacement-password"})
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        login("renamed", "personal-password").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            "DELETE",
            &endpoint,
            serde_json::json!({"username":"renamed"})
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        login("renamed", "replacement-password").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(fs::read_dir(data.join("rfs2-blobs")).unwrap().count(), 0);
    let key = fixture.unlock_key(master).unwrap();
    let survivor = files
        .create_account(
            &key,
            "survivor".into(),
            String::new(),
            crate::domain::UserRole::User,
            None,
        )
        .unwrap();
    let mut interrupted = files
        .create_account(
            &key,
            "interrupted".into(),
            String::new(),
            crate::domain::UserRole::User,
            None,
        )
        .unwrap();
    let keep = Uuid::new_v4();
    for (owner, id) in [(&survivor.id, keep), (&interrupted.id, Uuid::new_v4())] {
        files
            .begin_upload(&key, owner, id, None)
            .unwrap()
            .finish(|| false, None)
            .unwrap();
    }
    interrupted.active = false;
    interrupted.deletion_pending = true;
    fixture
        .accounts()
        .update_account(&mut interrupted, None)
        .unwrap();
    assert!(gate.close(false).await.unwrap());
    drop(app);
    drop(files);
    drop(fixture);
    let (reopened, fixture) = Files::start(Fixture::open_runtime(&data).unwrap(), false).unwrap();
    assert!(
        fixture
            .accounts()
            .get_user(&interrupted.id)
            .unwrap()
            .is_none()
    );
    assert!(
        reopened
            .open_file(&key, &survivor.id, keep)
            .unwrap()
            .is_some()
    );
    assert_eq!(fs::read_dir(data.join("rfs2-blobs")).unwrap().count(), 1);
    drop(reopened);
    drop(fixture);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn stale_session_cannot_mutate_metadata_or_publish_upload() {
    let data = std::env::temp_dir().join(format!("rfs2-revocation-{}", Uuid::new_v4()));
    let master = b"synthetic revoked upload master";
    crate::key_store::init_fixture(&data, master, Profile::STANDARD, None).unwrap();
    let fixture = Fixture::open(&data).unwrap();
    let mut owner = fixture.add_login_test_account(
        master,
        "revoked-owner",
        "",
        crate::domain::UserRole::User,
        true,
    );
    let key = fixture.unlock_key(master).unwrap();
    let (files, fixture) = Files::start(fixture, true).unwrap();
    let files = Arc::new(files);
    let gate = Arc::new(Gate::new());
    assert!(gate.begin_unlock());
    let (token, csrf) = gate.sessions.create(&owner).unwrap();
    let session = gate.sessions.access(&token).unwrap();
    assert!(gate.finish_unlock(Some(key)));
    let root = gate.lifecycle.lock().unwrap().key.clone().unwrap();
    let app = file_routes(gate.clone(), files.clone(), false, None);
    let cookie = BrowserSession {
        cookie: format!("rfs_session={token}"),
        csrf,
    };
    let id = Uuid::new_v4();
    let mutation = Mutation {
        gate: &gate,
        token: &token,
        session: &session,
    };
    let mut upload = files
        .begin_upload(&root, &owner.id, id, Some(&mutation))
        .unwrap();
    upload.push(b"must remain unpublished").unwrap();

    // The account update has committed, but the HTTP revocation signal and
    // session removal have not yet reached workers admitted under the old version.
    owner.password_hash = "replacement hash".into();
    fixture.accounts().update_account(&mut owner, None).unwrap();
    assert!(gate.sessions.is_live(&token));
    let response = app
        .clone()
        .oneshot(
            browser(Request::post("/folders"), Some(&cookie))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"stale mutation"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(matches!(
        upload
            .finish(|| false, Some(&mutation))
            .unwrap_err()
            .downcast_ref::<MutationDenied>(),
        Some(MutationDenied::Revoked)
    ));
    assert!(files.open_file(&root, &owner.id, id).unwrap().is_none());
    assert!(
        fixture
            .accounts()
            .list_child_folders(&owner.id, Some(&crate::metadata::root_folder_id(&owner.id)))
            .unwrap()
            .is_empty()
    );

    // Logout can win after the Redb transaction has verified the current
    // account. The publication barrier must still reject the removed token.
    let (token, _) = gate.sessions.create(&owner).unwrap();
    let session = gate.sessions.access(&token).unwrap();
    let mutation = Mutation {
        gate: &gate,
        token: &token,
        session: &session,
    };
    let id = Uuid::new_v4();
    let mut upload = files
        .begin_upload(&root, &owner.id, id, Some(&mutation))
        .unwrap();
    upload.push(b"logout before publication").unwrap();
    let error = upload
        .commit(
            || false,
            |point| {
                if point == "pre-commit" {
                    let _state = gate.lifecycle.lock().unwrap();
                    gate.sessions.remove(&token);
                }
                Ok(())
            },
            Some(&mutation),
        )
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<MutationDenied>(),
        Some(MutationDenied::Revoked)
    ));
    assert!(files.open_file(&root, &owner.id, id).unwrap().is_none());
    drop((app, files, fixture));
    fs::remove_dir_all(data).unwrap();
}

#[tokio::test]
async fn locking_at_upload_commit_leaves_publication_uncommitted() {
    let data = std::env::temp_dir().join(format!("rfs2-lock-commit-{}", Uuid::new_v4()));
    let master = b"synthetic lock publication master";
    crate::key_store::init_fixture(&data, master, Profile::STANDARD, None).unwrap();
    let fixture = Fixture::open(&data).unwrap();
    let owner = fixture.add_login_test_account(
        master,
        "locking-owner",
        "",
        crate::domain::UserRole::User,
        true,
    );
    let key = fixture.unlock_key(master).unwrap();
    let (files, fixture) = Files::start(fixture, true).unwrap();
    let files = Arc::new(files);
    let gate = Arc::new(Gate::new());
    assert!(gate.begin_unlock());
    let (token, _) = gate.sessions.create(&owner).unwrap();
    let session = gate.sessions.access(&token).unwrap();
    assert!(gate.finish_unlock(Some(key)));
    let root = gate.lifecycle.lock().unwrap().key.clone().unwrap();
    let lease = gate.admit().unwrap();
    let id = Uuid::new_v4();
    let mut upload = files.begin_upload(&root, &owner.id, id, None).unwrap();
    upload.push(b"must remain unpublished").unwrap();

    let (entered, at_commit) = tokio::sync::oneshot::channel();
    let entered = std::cell::Cell::new(Some(entered));
    let (proceed, resume) = std::sync::mpsc::channel();
    let worker_gate = gate.clone();
    let publishing = tokio::task::spawn_blocking(move || {
        let _lease = lease;
        let mutation = Mutation {
            gate: &worker_gate,
            token: &token,
            session: &session,
        };
        upload
            .commit(
                || false,
                |point| {
                    if point == "pre-commit" {
                        entered.take().unwrap().send(()).unwrap();
                        resume.recv_timeout(Duration::from_secs(5)).unwrap();
                    }
                    Ok(())
                },
                Some(&mutation),
            )
            .unwrap_err()
            .downcast::<MutationDenied>()
            .unwrap()
    });
    tokio::time::timeout(Duration::from_secs(5), at_commit)
        .await
        .unwrap()
        .unwrap();
    let locking_gate = gate.clone();
    let locking = tokio::spawn(async move { locking_gate.close(false).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(5), async {
        while gate.phase() != Phase::Locking {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    proceed.send(()).unwrap();
    assert!(matches!(*publishing.await.unwrap(), MutationDenied::Locked));
    assert!(locking.await.unwrap());
    assert!(files.open_file(&root, &owner.id, id).unwrap().is_none());
    drop((files, fixture));
    fs::remove_dir_all(data).unwrap();
}

#[tokio::test]
async fn transfer_progress_refreshes_sessions_and_expired_uploads_cannot_commit() {
    let data = std::env::temp_dir().join(format!("rfs2-session-timeout-{}", Uuid::new_v4()));
    let master = b"synthetic session timeout master";
    crate::key_store::init_fixture(&data, master, Profile::STANDARD, None).unwrap();
    let fixture = Fixture::open(&data).unwrap();
    let owner = fixture.add_login_test_account(
        master,
        "timeout-owner",
        "",
        crate::domain::UserRole::User,
        true,
    );
    let key = fixture.unlock_key(master).unwrap();
    let (files, fixture) = Files::start(fixture, true).unwrap();
    let files = Arc::new(files);
    let gate = Arc::new(Gate::new());
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(key)));
    let root = gate.lifecycle.lock().unwrap().key.clone().unwrap();
    let app = file_routes(gate.clone(), files.clone(), false, None);
    let (token, csrf) = gate.sessions.create(&owner).unwrap();
    let cookie = BrowserSession {
        cookie: format!("rfs_session={token}"),
        csrf,
    };
    let id = Uuid::new_v4();
    let path = format!("/files/{id}");
    let step = Duration::from_secs(59 * 60);

    let upload_gate = gate.clone();
    let upload_body = stream::iter((0..3).map(move |_| {
        upload_gate.sessions.advance(step);
        Ok::<_, io::Error>(Bytes::from(vec![0; BLOCK]))
    }));
    let response = request(
        app.clone(),
        "PUT",
        &path,
        &cookie,
        None,
        Body::from_stream(upload_body),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);

    let response = request(app.clone(), "GET", &path, &cookie, None, Body::empty()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut download = response.into_body().into_data_stream();
    for _ in 0..2 {
        gate.sessions.advance(step);
        assert_eq!(download.next().await.unwrap().unwrap().len(), BLOCK);
    }
    gate.sessions.advance(Duration::from_secs(60 * 60));
    assert!(download.next().await.is_none());
    assert!(!gate.sessions.is_live(&token));
    assert_eq!(
        request(app.clone(), "GET", &path, &cookie, None, Body::empty())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let (token, _) = gate.sessions.create(&owner).unwrap();
    let session = gate.sessions.access(&token).unwrap();
    let mutation = Mutation {
        gate: &gate,
        token: &token,
        session: &session,
    };
    let id = Uuid::new_v4();
    let mut upload = files
        .begin_upload(&root, &owner.id, id, Some(&mutation))
        .unwrap();
    upload.push(b"expire just before commit").unwrap();
    let error = upload
        .commit(
            || false,
            |point| {
                if point == "pre-commit" {
                    gate.sessions.advance(Duration::from_secs(60 * 60));
                }
                Ok(())
            },
            Some(&mutation),
        )
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<MutationDenied>(),
        Some(MutationDenied::Revoked)
    ));
    assert!(files.open_file(&root, &owner.id, id).unwrap().is_none());
    drop((download, app, files, fixture));
    fs::remove_dir_all(data).unwrap();
}

#[tokio::test]
async fn login_limits_use_tcp_peer_and_separate_verification_from_file_jobs() {
    let data = std::env::temp_dir().join(format!("rfs2-login-limits-{}", Uuid::new_v4()));
    let master = b"synthetic login limits master";
    crate::key_store::init_fixture(&data, master, Profile::STANDARD, None).unwrap();
    let fixture = Fixture::open(&data).unwrap();
    let hash = crate::auth::hash_password("correct-password").unwrap();
    let account = fixture.add_login_test_account(
        master,
        "limit-user",
        &hash,
        crate::domain::UserRole::User,
        true,
    );
    let (files, fixture) = Files::start(fixture, true).unwrap();
    let gate = Arc::new(Gate::new());
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(fixture.unlock_key(master).unwrap())));
    let files = Arc::new(files);
    let service = Service::new(gate.clone(), files.clone(), false, None);
    let peer = SocketAddr::from(([192, 0, 2, 1], 1024));
    let request_for = |peer, forwarded| {
        browser(Request::post("/login"), None)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", forwarded)
            .header("forwarded", format!("for={forwarded}"))
            .extension(ConnectInfo(peer))
            .body(Body::from(
                r#"{"username":"limit-user","password":"correct-password"}"#,
            ))
            .unwrap()
    };

    let file_slots = service
        .permits
        .clone()
        .acquire_many_owned(16)
        .await
        .unwrap();
    assert_eq!(
        login(State(service.clone()), request_for(peer, "203.0.113.1"))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    drop(file_slots);

    let first = service
        .login_limits
        .verifiers
        .clone()
        .try_acquire_owned()
        .unwrap();
    let second = service
        .login_limits
        .verifiers
        .clone()
        .try_acquire_owned()
        .unwrap();
    assert_eq!(
        login(State(service.clone()), request_for(peer, "203.0.113.2"))
            .await
            .unwrap_err(),
        StatusCode::TOO_MANY_REQUESTS
    );
    let (token, _) = gate.sessions.create(&account).unwrap();
    let jar = CookieJar::new().add(axum_extra::extract::cookie::Cookie::new(
        "rfs_session",
        token,
    ));
    assert!(service.admit(Some(&jar)).is_ok());
    drop((first, second));

    let app = file_routes(gate, files, false, None);
    for port in 1024..1029 {
        let mut request = request_for(SocketAddr::new(peer.ip(), port), "203.0.113.3");
        *request.body_mut() = Body::from(r#"{"username":"unknown-user","password":"invalid"}"#);
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let mut blocked = request_for(SocketAddr::new(peer.ip(), 1029), "203.0.113.4");
    *blocked.body_mut() = Body::from(r#"{"username":"unknown-user","password":"invalid"}"#);
    assert_eq!(
        app.clone().oneshot(blocked).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    let mut oversized = request_for(peer, "203.0.113.5");
    *oversized.body_mut() =
        Body::from_stream(stream::iter([Ok::<_, io::Error>(Bytes::from(vec![
            b'x';
            LOGIN_BODY_LIMIT
                + 1
        ]))]));
    assert_eq!(
        app.clone().oneshot(oversized).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    let mut no_peer = request_for(peer, "203.0.113.6");
    no_peer.extensions_mut().remove::<ConnectInfo<SocketAddr>>();
    assert_eq!(
        app.oneshot(no_peer).await.unwrap().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    drop((service, fixture));
    fs::remove_dir_all(data).unwrap();
}

#[tokio::test]
async fn login_body_deadline_rejects_stalled_reads() {
    let request = Request::post("/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream::pending::<
            std::result::Result<Bytes, io::Error>,
        >()))
        .unwrap();
    assert_eq!(
        read_login(request, Duration::ZERO).await.err(),
        Some(StatusCode::REQUEST_TIMEOUT)
    );
}

#[tokio::test]
async fn csrf_is_session_bound_and_rejects_uploads_before_polling_the_body() {
    let data = std::env::temp_dir().join(format!("rfs2-csrf-{}", Uuid::new_v4()));
    let master = b"synthetic csrf test master";
    crate::key_store::init_fixture(&data, master, Profile::STANDARD, None).unwrap();
    let fixture = Fixture::open(&data).unwrap();
    let owner = fixture.add_login_test_account(
        master,
        "csrf-owner",
        "",
        crate::domain::UserRole::User,
        true,
    );
    let gate = Arc::new(Gate::new());
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(fixture.unlock_key(master).unwrap())));
    let (files, fixture) = Files::start(fixture, true).unwrap();
    let (token, csrf) = gate.sessions.create(&owner).unwrap();
    let (_, other_csrf) = gate.sessions.create(&owner).unwrap();
    let session = BrowserSession {
        cookie: format!("rfs_session={token}"),
        csrf,
    };
    let app = file_routes(gate.clone(), Arc::new(files), false, None);

    for (path, origin, token) in [
        ("/login", None, None),
        ("/login", Some("https://localhost:3000"), None),
        ("/files/upload", None, Some(session.csrf.as_str())),
        ("/files/upload", Some("http://localhost:3000"), None),
        (
            "/files/upload",
            Some("http://localhost:3000"),
            Some(other_csrf.as_str()),
        ),
        (
            "/logout",
            Some("http://other.localhost:3000"),
            Some(session.csrf.as_str()),
        ),
        (
            "/admin/users",
            Some("http://localhost:3000"),
            Some(other_csrf.as_str()),
        ),
    ] {
        let mut request = Request::post(path)
            .header(header::HOST, "localhost:3000")
            .header(header::COOKIE, &session.cookie);
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        if let Some(token) = token {
            request = request.header(csrf::TOKEN_HEADER, token);
        }
        let body = Body::from_stream(stream::poll_fn(
            |_| -> std::task::Poll<Option<std::result::Result<Bytes, io::Error>>> {
                panic!("CSRF rejection must not poll the request body")
            },
        ));
        let rejected = app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert!(gate.sessions.is_live(&token));
    let page = request(app.clone(), "GET", "/", &session, None, Body::empty()).await;
    assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
    let html = to_bytes(page.into_body(), 200_000).await.unwrap();
    assert!(std::str::from_utf8(&html).unwrap().contains(&session.csrf));
    let logout = request(app, "POST", "/logout", &session, None, Body::empty()).await;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    assert!(!gate.sessions.is_live(&token));
    drop(fixture);
    fs::remove_dir_all(data).unwrap();
}

#[tokio::test]
async fn public_origin_protects_sessions_and_keeps_range_transfers_working() {
    let data = std::env::temp_dir().join(format!("rfs2-public-origin-{}", Uuid::new_v4()));
    let master = b"synthetic public origin master";
    crate::key_store::init_fixture(&data, master, Profile::STANDARD, None).unwrap();
    let fixture = Fixture::open(&data).unwrap();
    let hash = crate::auth::hash_password("temporary-password").unwrap();
    let mut user = fixture.add_login_test_account(
        master,
        "proxied-reader",
        &hash,
        crate::domain::UserRole::User,
        true,
    );
    user.password_change_required = true;
    fixture.accounts().update_account(&mut user, None).unwrap();
    let gate = Arc::new(Gate::new());
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(fixture.unlock_key(master).unwrap())));
    let (files, fixture) = Files::start(fixture, true).unwrap();
    let origin = "https://files.example:8443";
    let app = file_routes(
        gate,
        Arc::new(files),
        false,
        Some(PublicOrigin::parse(origin).unwrap()),
    );
    let proxied = |method: Method, path: &str, source: &str, session: Option<&BrowserSession>| {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "127.0.0.1:8082")
            .header(header::ORIGIN, source)
            .header(
                "Forwarded",
                "host=files.example:8443;proto=https;for=203.0.113.1",
            )
            .header("X-Forwarded-Host", "files.example:8443")
            .header("X-Forwarded-Proto", "https")
            .header("X-Forwarded-For", "203.0.113.1")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))));
        if let Some(session) = session {
            request
                .header(header::COOKIE, &session.cookie)
                .header(csrf::TOKEN_HEADER, &session.csrf)
        } else {
            request
        }
    };

    let bad = proxied(Method::POST, "/login", "http://127.0.0.1:8082", None)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(bad).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let login = proxied(Method::POST, "/login", origin, None)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"username":"proxied-reader","password":"temporary-password"}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(login).await.unwrap();
    assert!(
        response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("; Secure")
    );
    let session = BrowserSession::from_response(&response);

    let change = proxied(Method::POST, "/change-password", origin, Some(&session))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"password":"new-browser-password","confirmation":"new-browser-password"}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(change).await.unwrap();
    assert!(
        response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("; Secure")
    );
    let session = BrowserSession::from_response(&response);

    let path = format!("/files/{}", Uuid::new_v4());
    let wrong_port = proxied(Method::PUT, &path, "https://files.example", Some(&session))
        .body(Body::from("abcdef"))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(wrong_port).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let upload = proxied(Method::PUT, &path, origin, Some(&session))
        .body(Body::from_stream(stream::iter([Ok::<_, io::Error>(
            Bytes::from_static(b"abcdef"),
        )])))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(upload).await.unwrap().status(),
        StatusCode::CREATED
    );
    let download = Request::get(&path)
        .header(header::COOKIE, &session.cookie)
        .header(header::RANGE, "bytes=1-3")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(download).await.unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(to_bytes(response.into_body(), 3).await.unwrap(), "bcd");

    let logout = proxied(Method::POST, "/logout", origin, Some(&session))
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(logout).await.unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.contains("; Secure") && cookie.contains("; Max-Age=0"));
    drop(fixture);
    fs::remove_dir_all(data).unwrap();
}
