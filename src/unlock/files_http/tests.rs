use super::*;
use axum::body::to_bytes;
use rust_file_server::rfs2_keys::Profile;
use tower::ServiceExt;

async fn request(
    app: Router,
    method: &str,
    path: &str,
    cookie: &str,
    range: Option<&str>,
    body: Body,
) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, cookie);
    if let Some(range) = range {
        request = request.header(header::RANGE, range);
    }
    if matches!(path, "/experimental/login" | "/login") {
        request = request.header(header::CONTENT_TYPE, "application/json");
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
        request(app.clone(), "PUT", &path, "", None, Body::empty())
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
        "",
        None,
        Body::from(r#"{"username":"synthetic-active","password":"fixture-http-password"}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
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
    ));
    async fn status(app: &Router, method: &str, path: &str) -> StatusCode {
        request(app.clone(), method, path, "", None, Body::empty())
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
        "",
        None,
        Body::from(r#"{"username":"synthetic-active","password":"fixture-http-password"}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let header = login.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(header.contains("; Path=/;"));
    let cookie = header.split(';').next().unwrap();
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
    fixture.accounts().update_account(&mut changing).unwrap();
    let mut pending =
        fixture.add_login_test_account(master, "pending-user", &hash, UserRole::User, true);
    pending.deletion_pending = true;
    fixture.accounts().update_account(&mut pending).unwrap();
    let accounts = fixture.accounts();
    let active_account = accounts
        .get_user_by_username("synthetic-active")
        .unwrap()
        .unwrap();
    assert!(
        accounts
            .rename_user(&other_account.id, &active_account.username)
            .is_err()
    );
    let renamed = accounts
        .rename_user(&other_account.id, "second-user")
        .unwrap()
        .unwrap();
    assert_eq!(renamed.encrypted_data_key, other_account.encrypted_data_key);
    assert_eq!(renamed.auth_version, other_account.auth_version);
    let public = serde_json::to_value(crate::domain::UserInfo::from(&renamed)).unwrap();
    assert!(public.get("encrypted_data_key").is_none());
    assert!(public.get("password_hash").is_none());
    let root = accounts.ensure_root_folder(&active_account.id).unwrap();
    let folder = accounts
        .create_folder(&active_account.id, Some(&root.id), "private")
        .unwrap();
    assert!(
        accounts
            .create_folder(&other_account.id, Some(&folder.id), "foreign")
            .is_err()
    );
    assert!(
        accounts
            .rename_folder(&other_account.id, &folder.id, "foreign")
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
    ));
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(fixture.unlock_key(master).unwrap())));

    async fn login(app: &Router, username: &str, password: &str) -> Response {
        request(
            app.clone(),
            "POST",
            "/login",
            "",
            None,
            Body::from(serde_json::json!({"username": username, "password": password}).to_string()),
        )
        .await
    }
    for (username, attempt) in [
        ("synthetic-active", "incorrect"),
        ("missing-user", password),
        ("disabled-user", password),
        ("change-required", password),
        ("pending-user", password),
        ("admin-user", password),
    ] {
        let response = login(&app, username, attempt).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{username}");
        assert!(response.headers().get(header::SET_COOKIE).is_none());
    }
    let invalid = request(app.clone(), "POST", "/login", "", None, Body::from("{")).await;
    assert!(invalid.status().is_client_error());
    assert!(invalid.headers().get(header::SET_COOKIE).is_none());
    fn cookie(response: &Response) -> &str {
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
    }
    let owner_login = login(&app, "synthetic-active", password).await;
    let other_login = login(&app, "second-user", password).await;
    let owner = cookie(&owner_login);
    let other = cookie(&other_login);
    let path = format!("/files/{}", Uuid::new_v4());
    let content = "private RFS2 bytes";
    assert_eq!(
        request(app.clone(), "PUT", &path, owner, None, Body::from(content))
            .await
            .status(),
        StatusCode::CREATED
    );
    for method in ["GET", "DELETE"] {
        let anonymous = request(app.clone(), method, &path, "", None, Body::empty()).await;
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
            cookie(&new_login),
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
