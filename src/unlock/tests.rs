use super::*;
use axum::body::Body;
use tower::ServiceExt;

#[test]
fn protocol_and_peer_checks_fail_closed() {
    assert_eq!(header([1, 2, 0, 4]).unwrap(), (Op::Unlock, 1024));
    for bytes in [
        [0, 2, 1, 0],
        [1, 9, 0, 0],
        [1, 2, 0, 0],
        [1, 2, 1, 4],
        [1, 1, 1, 0],
        [1, 3, 1, 0],
    ] {
        assert!(header(bytes).is_err());
    }
    assert!(check_uid(1000, 1000).is_ok());
    assert_eq!(
        check_uid(1000, 1001).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(check_uid(1000, 0).is_err());
}

async fn request_status(app: Router, uri: &str) -> StatusCode {
    app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn lock_waits_for_leases_and_revokes_sessions() {
    let gate = Arc::new(Gate::new());
    assert_eq!(
        request_status(router(gate.clone()), "/login").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        request_status(router(gate.clone()), "/ready").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(gate.begin_unlock());
    assert_eq!(gate.phase(), Phase::Unlocking);
    assert!(!gate.begin_unlock());
    assert!(!gate.close(false).await.unwrap());
    assert!(!gate.finish_unlock(None));
    assert_eq!(gate.phase(), Phase::Locked);
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(SecretKey::generate().unwrap())));
    assert_eq!(
        request_status(router(gate.clone()), "/ready").await,
        StatusCode::NO_CONTENT
    );

    let user = crate::domain::UserAccount {
        id: "synthetic".into(),
        username: "synthetic".into(),
        password_hash: String::new(),
        auth_version: 1,
        active: true,
        deletion_pending: false,
        role: crate::domain::UserRole::User,
        password_change_required: false,
        encrypted_data_key: String::new(),
    };
    let (session, _) = gate.sessions.create(&user).unwrap();
    let mut lease = gate.admit().unwrap();
    let copy = gate.clone();
    let lock = tokio::spawn(async move { copy.close(false).await.unwrap() });
    lease.changed().await.unwrap();
    assert_eq!(gate.phase(), Phase::Locking);
    assert!(gate.admit().is_none());
    assert!(!gate.sessions.is_live(&session));
    assert!(!lock.is_finished());
    drop(lease);
    assert!(lock.await.unwrap());
    assert!(gate.lifecycle.lock().unwrap().key.is_none());
    assert!(gate.begin_unlock());
    gate.close(true).await.unwrap();
    assert!(!gate.finish_unlock(Some(SecretKey::generate().unwrap())));
    assert_eq!(gate.phase(), Phase::Shutdown);
    assert!(gate.lifecycle.lock().unwrap().key.is_none());
}

#[tokio::test]
async fn lock_cancels_a_stalled_protected_handler() {
    let gate = Arc::new(Gate::new());
    assert!(gate.begin_unlock());
    assert!(gate.finish_unlock(Some(SecretKey::generate().unwrap())));
    let started = Arc::new(tokio::sync::Notify::new());
    let arrived = started.clone();
    let app = Router::new()
        .route(
            "/",
            get(move || {
                let arrived = arrived.clone();
                async move {
                    arrived.notify_one();
                    std::future::pending::<StatusCode>().await
                }
            }),
        )
        .layer(middleware::from_fn_with_state(gate.clone(), protected));
    let request = tokio::spawn(request_status(app, "/"));
    started.notified().await;
    gate.close(false).await.unwrap();
    assert_eq!(request.await.unwrap(), StatusCode::SERVICE_UNAVAILABLE);
}
