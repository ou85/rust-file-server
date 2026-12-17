use super::*;
use serde_json::Value;
use std::time::Duration;

const USER: &str = "/admin/users/test-user";

async fn call(app: &Arc<App>, cookie: &str, method: &str, path: &str, body: Value) -> Response {
    create_router(app.clone())
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn data(response: Response) -> Value {
    assert!(response.status().is_success(), "{}", response.status());
    serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap()
}

fn session(response: Response) -> String {
    assert_eq!(response.status(), StatusCode::OK);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn login(app: &Arc<App>, username: &str, password: &str) -> Response {
    call(
        app,
        "",
        "POST",
        "/login",
        json!({ "username": username, "password": password }),
    )
    .await
}

async fn upload(app: &Arc<App>, cookie: &str, path: &str) -> String {
    let response = create_router(app.clone()).oneshot(
        Request::builder().method("POST").uri(format!("/files/upload?relative_path={path}"))
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, "multipart/form-data; boundary=boundary")
            .body(Body::from("--boundary\r\nContent-Disposition: form-data; name=\"files\"; filename=\"a.txt\"\r\n\r\ncontent\r\n--boundary--\r\n")).unwrap()
    ).await.unwrap();
    data(response).await[0]["id"].as_str().unwrap().to_owned()
}

async fn download(app: &Arc<App>, cookie: &str, id: &str) {
    let response = call(
        app,
        cookie,
        "GET",
        &format!("/files/{id}/download"),
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), 100).await.unwrap(),
        "content"
    );
}

fn restart(app: Arc<App>) -> Arc<App> {
    let config = Arc::into_inner(app)
        .expect("test still holds a server reference")
        .config;
    Arc::new(App::new(config).unwrap())
}

#[tokio::test]
async fn admin_crud_keeps_keys_and_lists_only_public_fields() {
    let (app, dir) = test_app();
    let admin = admin_cookie(&app);
    let cookie = user_cookie(&app);
    let id = upload(&app, &cookie, "test.txt").await;
    let account = app.metadata.get_user("test-user").unwrap().unwrap();
    let users = data(call(&app, &admin, "GET", "/admin/users", Value::Null).await).await;
    let entry = &users[1];
    assert_eq!(
        entry,
        &json!({"id":"test-user","username":"user","role":"user","current":false,
        "active":true,"password_change_required":false,"deletion_pending":false,"file_count":1,"total_bytes":7})
    );
    let rename = format!("{USER}/name");
    assert_eq!(
        call(&app, &admin, "PUT", &rename, json!({"username":"admin"}))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    data(call(&app, &admin, "PUT", &rename, json!({"username":"renamed"})).await).await;
    download(&app, &cookie, &id).await;
    data(
        call(
            &app,
            &admin,
            "PATCH",
            USER,
            json!({"password":"reset-password"}),
        )
        .await,
    )
    .await;
    assert_eq!(
        login(&app, "renamed", "test-password").await.status(),
        StatusCode::UNAUTHORIZED
    );
    let temporary = session(login(&app, "renamed", "reset-password").await);
    assert_eq!(
        call(&app, &temporary, "GET", "/files", Value::Null)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let changed = session(
        call(
            &app,
            &temporary,
            "POST",
            "/change-password",
            json!({"password":"new-password","confirmation":"new-password"}),
        )
        .await,
    );
    download(&app, &changed, &id).await;
    let saved = app
        .metadata
        .get_user_by_username("renamed")
        .unwrap()
        .unwrap();
    assert_eq!(saved.id, account.id);
    assert!(saved.encrypted_data_key == account.encrypted_data_key);
    data(call(&app, &admin, "PATCH", USER, json!({"role":"admin"})).await).await;
    assert_eq!(
        call(&app, &changed, "GET", "/admin/users", Value::Null)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let promoted = session(login(&app, "renamed", "new-password").await);
    data(call(&app, &promoted, "GET", "/admin/users", Value::Null).await).await;
    data(call(&app, &admin, "PATCH", USER, json!({"role":"user"})).await).await;
    download(&app, &account_cookie(&app, "renamed"), &id).await;
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn inactive_accounts_persist_and_old_sessions_never_revive() {
    let (app, dir) = test_app();
    let admin = admin_cookie(&app);
    let cookie = user_cookie(&app);
    let second = user_cookie(&app);
    let id = upload(&app, &cookie, "folder%2Ffile.txt").await;
    let stream = call(
        &app,
        &cookie,
        "GET",
        &format!("/files/{id}/stream"),
        Value::Null,
    )
    .await;
    assert_eq!(stream.status(), StatusCode::OK);
    data(call(&app, &admin, "PATCH", USER, json!({"active":false})).await).await;
    assert!(to_bytes(stream.into_body(), 100).await.unwrap().is_empty());
    for path in [
        "/me",
        "/folders",
        "/files",
        "/storage",
        &format!("/files/{id}/download"),
        &format!("/files/{id}/open"),
        &format!("/files/{id}/stream"),
    ] {
        assert_eq!(
            call(&app, &cookie, "GET", path, Value::Null).await.status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        call(&app, &second, "POST", "/files/upload", Value::Null)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        login(&app, "user", "test-password").await.status(),
        StatusCode::UNAUTHORIZED
    );
    data(call(&app, &admin, "PATCH", USER, json!({"active":true})).await).await;
    for token in [&cookie, &second] {
        assert_eq!(
            call(&app, token, "GET", "/files", Value::Null)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    let current = session(login(&app, "user", "test-password").await);
    download(&app, &current, &id).await;
    data(call(&app, &admin, "PATCH", USER, json!({"active":false})).await).await;
    let app = restart(app);
    assert!(!app.metadata.get_user("test-user").unwrap().unwrap().active);
    assert_eq!(
        login(&app, "user", "test-password").await.status(),
        StatusCode::UNAUTHORIZED
    );
    data(
        call(
            &app,
            &admin_cookie(&app),
            "PATCH",
            USER,
            json!({"active":true}),
        )
        .await,
    )
    .await;
    download(
        &app,
        &session(login(&app, "user", "test-password").await),
        &id,
    )
    .await;
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn delete_nested_files_and_partials_only_for_confirmed_owner() {
    let (app, dir) = test_app();
    let admin = admin_cookie(&app);
    let cookie = user_cookie(&app);
    let mut other = app.metadata.get_user("test-user").unwrap().unwrap();
    other.id = "other-id".into();
    other.username = "other".into();
    other.encrypted_data_key = app.crypto.create_wrapped_user_key().unwrap();
    app.metadata.create_user(&other).unwrap();
    let keep = account_cookie(&app, "other");
    let id = upload(&app, &cookie, "one%2Ftwo%2Ftest.txt").await;
    let keep_id = upload(&app, &keep, "one%2Ftwo%2Ftest.txt").await;
    let folder = app
        .metadata
        .get_file(&id)
        .unwrap()
        .unwrap()
        .folder_id
        .unwrap();
    let parent = app
        .metadata
        .get_folder(&folder)
        .unwrap()
        .unwrap()
        .parent_id
        .unwrap();
    for (blob, owner) in [("partial", "test-user"), ("keep", "other-id")] {
        app.metadata.track_blob(blob, owner).unwrap();
        app.storage.create_file_writer(blob).unwrap();
    }
    assert_eq!(
        call(&app, &admin, "DELETE", USER, json!({"username":"other"}))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    download(&app, &cookie, &id).await;
    assert_eq!(
        call(&app, &admin, "DELETE", USER, json!({"username":"user"}))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(app.metadata.get_user("test-user").unwrap().is_none());
    assert!(app.metadata.get_user_by_username("user").unwrap().is_none());
    assert!(app.metadata.root_folder("test-user").unwrap().is_none());
    for folder_id in [folder, parent] {
        assert!(app.metadata.get_folder(&folder_id).unwrap().is_none());
    }
    assert!(app.metadata.get_file(&id).unwrap().is_none());
    assert!(!dir.join("blobs").join(&id).exists());
    assert!(!dir.join("tmp/partial.partial").exists());
    assert!(dir.join("tmp/keep.partial").exists());
    assert_eq!(
        call(&app, &cookie, "GET", "/me", Value::Null)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    download(&app, &keep, &keep_id).await;
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn partial_deletion_is_retryable_by_admin_or_restart() {
    for restart_server in [false, true] {
        let (app, dir) = test_app();
        let admin = admin_cookie(&app);
        let cookie = user_cookie(&app);
        let mut ids = [
            upload(&app, &cookie, "a").await,
            upload(&app, &cookie, "b").await,
        ];
        ids.sort();
        let blocked = dir.join("blobs").join(&ids[1]);
        fs::remove_file(&blocked).unwrap();
        fs::create_dir(&blocked).unwrap();
        let confirmation = json!({"username":"user"});
        assert_eq!(
            call(&app, &admin, "DELETE", USER, confirmation.clone())
                .await
                .status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(!dir.join("blobs").join(&ids[0]).exists());
        let user = app.metadata.get_user("test-user").unwrap().unwrap();
        assert!(user.deletion_pending && !user.active);
        assert_eq!(
            app.metadata
                .list_files_for_owner("test-user")
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            call(&app, &admin, "PATCH", USER, json!({"active":true}))
                .await
                .status(),
            StatusCode::CONFLICT
        );
        fs::remove_dir(blocked).unwrap();
        let app = if restart_server {
            restart(app)
        } else {
            assert_eq!(
                call(&app, &admin, "DELETE", USER, confirmation)
                    .await
                    .status(),
                StatusCode::NO_CONTENT
            );
            app
        };
        assert!(app.metadata.get_user("test-user").unwrap().is_none());
        assert!(app.metadata.list_files().unwrap().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test]
async fn deletion_cancels_stalled_multipart_and_removes_its_files() {
    use futures::{StreamExt, stream};
    let (app, dir) = test_app();
    let cookie = user_cookie(&app);
    let prefix = Bytes::from_static(b"--part\r\nContent-Disposition: form-data; name=\"files\"; filename=\"a.txt\"\r\n\r\npartial contents");
    let stream = stream::iter([Ok::<_, std::io::Error>(prefix)]).chain(stream::pending());
    let request = Request::builder()
        .method("POST")
        .uri("/files/upload")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=part")
        .body(Body::from_stream(stream))
        .unwrap();
    let upload = tokio::spawn(create_router(app.clone()).oneshot(request));
    tokio::time::timeout(Duration::from_secs(5), async {
        while fs::read_dir(dir.join("tmp")).unwrap().next().is_none() {
            tokio::task::yield_now().await;
        }
        let response = call(
            &app,
            &admin_cookie(&app),
            "DELETE",
            USER,
            json!({"username":"user"}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            upload.await.unwrap().unwrap().status(),
            StatusCode::FORBIDDEN
        );
    })
    .await
    .unwrap();
    for folder in ["tmp", "blobs"] {
        assert_eq!(fs::read_dir(dir.join(folder)).unwrap().count(), 0);
    }
    assert!(app.metadata.pending_blobs().unwrap().is_empty());
    assert!(app.metadata.list_files().unwrap().is_empty());
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn regular_users_cannot_manage_accounts() {
    let (app, dir) = test_app();
    let cookie = user_cookie(&app);
    for (method, path, payload) in [
        ("GET", "/admin/users", Value::Null),
        (
            "POST",
            "/admin/users",
            json!({"username":"new","password":"temporary"}),
        ),
        (
            "PUT",
            "/admin/users/test-user/name",
            json!({"username":"other"}),
        ),
        (
            "POST",
            "/admin/users/test-user/request-password-change",
            Value::Null,
        ),
        ("PATCH", USER, json!({"active":false})),
        ("PATCH", USER, json!({"role":"admin"})),
        ("PATCH", USER, json!({"password":"changed-password"})),
        ("DELETE", USER, json!({"username":"user"})),
    ] {
        assert_eq!(
            call(&app, &cookie, method, path, payload).await.status(),
            StatusCode::FORBIDDEN
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn last_admin_is_protected_even_with_simultaneous_demotions() {
    let (app, dir) = test_app();
    let admin = admin_cookie(&app);
    let id = app
        .metadata
        .get_user_by_username("admin")
        .unwrap()
        .unwrap()
        .id;
    let path = format!("/admin/users/{id}");
    assert_eq!(
        call(&app, &admin, "DELETE", &path, json!({"username":"admin"}))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, &admin, "PATCH", &path, json!({"active":false}))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, &admin, "PATCH", &path, json!({"role":"user"}))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    data(call(&app, &admin, "PATCH", USER, json!({"role":"admin"})).await).await;
    let other = user_cookie(&app);
    let first = app.clone();
    let attempt = tokio::spawn(async move {
        call(&first, &admin, "PATCH", &path, json!({"role":"user"}))
            .await
            .status()
    });
    let second = call(&app, &other, "PATCH", USER, json!({"role":"user"}))
        .await
        .status();
    let mut results = [attempt.await.unwrap(), second];
    results.sort();
    assert_eq!(results, [StatusCode::OK, StatusCode::CONFLICT]);
    assert_eq!(
        app.metadata
            .list_users()
            .unwrap()
            .iter()
            .filter(|u| u.active && u.role == UserRole::Admin)
            .count(),
        1
    );
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn new_admin_must_change_password_and_can_be_deleted_without_files() {
    let (app, dir) = test_app();
    let admin = admin_cookie(&app);
    let payload = json!({"username":"second","password":"temporary","role":"admin"});
    let created = data(call(&app, &admin, "POST", "/admin/users", payload.clone()).await).await;
    assert_eq!(created["active"], true);
    assert_eq!(created["role"], "admin");
    assert_eq!(
        call(&app, &admin, "POST", "/admin/users", payload)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let cookie = session(login(&app, "second", "temporary").await);
    assert_eq!(
        call(&app, &cookie, "GET", "/admin/users", Value::Null)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let changed = session(
        call(
            &app,
            &cookie,
            "POST",
            "/change-password",
            json!({"password":"replacement","confirmation":"replacement"}),
        )
        .await,
    );
    data(call(&app, &changed, "GET", "/admin/users", Value::Null).await).await;
    let url = format!("/admin/users/{}", created["id"].as_str().unwrap());
    assert_eq!(
        call(&app, &admin, "DELETE", &url, json!({"username":"second"}))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(
        app.metadata
            .get_user_by_username("second")
            .unwrap()
            .is_none()
    );
    fs::remove_dir_all(dir).unwrap();
}
