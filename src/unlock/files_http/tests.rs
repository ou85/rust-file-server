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
    if path == "/experimental/login" {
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
    let (files, fixture) = Files::start(Fixture::open(&data).unwrap()).unwrap();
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
