use crate::domain::{UserAccount, UserRole};
use argon2::{
    Argon2, PasswordHash, PasswordVerifier,
    password_hash::{PasswordHasher, SaltString},
};
use rand::Rng;
use std::{collections::HashMap, sync::Mutex, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{sync::watch, time::Instant};

pub const MIN_PASSWORD_LEN: usize = 8;
const SESSION_IDLE: Duration = Duration::from_secs(60 * 60);
const SESSION_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

#[allow(
    dead_code,
    reason = "Shared account validation for RFS2 administration"
)]
pub fn validate_username(username: &str) -> Result<(), &'static str> {
    if !(3..=64).contains(&username.len())
        || !username
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._-".contains(character))
    {
        return Err(
            "Username must be 3-64 characters and contain only letters, numbers, '.', '_' or '-'",
        );
    }
    Ok(())
}

pub fn hash_password(password: &str) -> Result<String, Box<dyn std::error::Error>> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(format!("Password must contain at least {MIN_PASSWORD_LEN} characters").into());
    }
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let salt = SaltString::encode_b64(&bytes).map_err(|error| error.to_string())?;
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|error| error.to_string())?
        .to_string())
}

pub fn verify_password(password: &str, account: &UserAccount) -> bool {
    PasswordHash::new(&account.password_hash)
        .ok()
        .is_some_and(|hash| {
            Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .is_ok()
        })
}

#[derive(Clone, Debug)]
pub struct Session {
    pub csrf_token: String,
    pub user_id: String,
    #[allow(dead_code, reason = "Retained for administrative authorization")]
    pub role: UserRole,
    #[allow(dead_code, reason = "Retained for versioned session checks")]
    pub auth_version: u64,
    pub password_change_required: bool,
}

pub struct SessionStore {
    sessions: Mutex<HashMap<String, SessionEntry>>,
    #[cfg(test)]
    clock_offset: std::sync::atomic::AtomicU64,
}

struct SessionEntry {
    session: Session,
    absolute_deadline: Instant,
    idle_deadline: Instant,
    // Dropping the entry wakes operations waiting on this token.
    revoked: watch::Sender<()>,
}

impl SessionEntry {
    fn deadline(&self) -> Instant {
        self.absolute_deadline.min(self.idle_deadline)
    }
}

fn live_session<'a>(
    sessions: &'a mut HashMap<String, SessionEntry>,
    token: &str,
    now: Instant,
) -> Option<&'a mut SessionEntry> {
    if now >= sessions.get(token)?.deadline() {
        sessions.remove(token);
        return None;
    }
    sessions.get_mut(token)
}

#[derive(Debug)]
pub struct SessionError;

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session storage lock is poisoned")
    }
}
impl std::error::Error for SessionError {}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            #[cfg(test)]
            clock_offset: Default::default(),
        }
    }

    fn now(&self) -> Instant {
        let now = Instant::now();
        #[cfg(test)]
        let now =
            now + Duration::from_secs(self.clock_offset.load(std::sync::atomic::Ordering::Relaxed));
        now
    }

    #[cfg(test)]
    pub(crate) fn advance(&self, duration: Duration) {
        self.clock_offset
            .fetch_add(duration.as_secs(), std::sync::atomic::Ordering::Relaxed);
    }

    pub fn create(&self, account: &UserAccount) -> Result<(String, String), SessionError> {
        let mut bytes = [0u8; 64];
        rand::rng().fill_bytes(&mut bytes);
        let token = hex::encode(&bytes[..32]);
        let csrf = hex::encode(&bytes[32..]);
        let mut sessions = self.sessions.lock().map_err(|_| SessionError)?;
        let now = self.now();
        sessions.insert(
            token.clone(),
            SessionEntry {
                session: Session {
                    csrf_token: csrf.clone(),
                    user_id: account.id.clone(),
                    role: account.role,
                    auth_version: account.auth_version,
                    password_change_required: account.password_change_required,
                },
                absolute_deadline: now + SESSION_LIFETIME,
                idle_deadline: now + SESSION_IDLE,
                revoked: watch::channel(()).0,
            },
        );
        Ok((token, csrf))
    }

    pub fn valid_csrf(&self, token: &str, supplied: &[u8]) -> Option<bool> {
        let mut sessions = self.sessions.lock().ok()?;
        let entry = live_session(&mut sessions, token, self.now())?;
        Some(bool::from(
            entry.session.csrf_token.as_bytes().ct_eq(supplied),
        ))
    }

    pub fn is_live(&self, token: &str) -> bool {
        self.sessions
            .lock()
            .is_ok_and(|mut sessions| live_session(&mut sessions, token, self.now()).is_some())
    }

    pub fn access(&self, token: &str) -> Option<Session> {
        self.record_activity(token, |entry| entry.session.clone())
    }

    pub fn progress(&self, token: &str) -> bool {
        self.record_activity(token, |_| ()).is_some()
    }

    fn record_activity<T>(&self, token: &str, read: impl FnOnce(&SessionEntry) -> T) -> Option<T> {
        let mut sessions = self.sessions.lock().ok()?;
        let now = self.now();
        let entry = live_session(&mut sessions, token, now)?;
        entry.idle_deadline = now + SESSION_IDLE;
        Some(read(entry))
    }

    pub fn expire(&self) {
        if let Ok(mut sessions) = self.sessions.lock() {
            let now = self.now();
            sessions.retain(|_, entry| now < entry.deadline());
        }
    }

    pub async fn wait_revoked(&self, token: Option<&str>) {
        let Some(token) = token else {
            return std::future::pending().await;
        };
        loop {
            let (delay, mut revoked) = {
                let Ok(mut sessions) = self.sessions.lock() else {
                    return;
                };
                let now = self.now();
                let Some(entry) = live_session(&mut sessions, token, now) else {
                    return;
                };
                (entry.deadline() - now, entry.revoked.subscribe())
            };
            tokio::select! {
                _ = revoked.changed() => return,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }

    pub fn revoke_all(&self) {
        self.sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
    }

    #[allow(dead_code, reason = "Retained for account-level session revocation")]
    pub fn revoke_user(&self, id: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.retain(|_, entry| entry.session.user_id != id);
        }
    }

    #[allow(dead_code, reason = "Retained for GUI logout")]
    pub fn remove(&self, token: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> UserAccount {
        UserAccount {
            id: "user-id".into(),
            username: "user".into(),
            password_hash: hash_password("correct horse battery staple").unwrap(),
            auth_version: 7,
            active: true,
            deletion_pending: false,
            role: UserRole::User,
            password_change_required: false,
            encrypted_data_key: "unused-in-auth-test".into(),
        }
    }

    #[test]
    fn argon2id_passwords_and_versioned_sessions_work() {
        let account = account();
        assert!(verify_password("correct horse battery staple", &account));
        assert!(!verify_password("wrong password", &account));
        let sessions = SessionStore::new();
        let (token, _) = sessions.create(&account).unwrap();
        assert_eq!(sessions.access(&token).unwrap().auth_version, 7);
        assert_eq!(sessions.access(&token).unwrap().user_id, "user-id");
    }

    #[tokio::test]
    async fn idle_expiration_removes_tokens_and_wakes_waiters() {
        let sessions = SessionStore::new();
        let (token, _) = sessions.create(&account()).unwrap();
        let waiter = sessions.wait_revoked(Some(&token));
        tokio::pin!(waiter);
        assert!(futures::poll!(&mut waiter).is_pending());

        sessions.advance(SESSION_IDLE - Duration::from_secs(60));
        assert!(sessions.is_live(&token));
        sessions.advance(Duration::from_secs(60));
        sessions.expire();
        assert!(futures::poll!(&mut waiter).is_ready());
        assert!(!sessions.sessions.lock().unwrap().contains_key(&token));
        assert!(sessions.access(&token).is_none());
        assert!(!sessions.progress(&token));
    }

    #[test]
    fn requests_and_progress_refresh_idle_only_up_to_absolute_expiration() {
        let sessions = SessionStore::new();
        let (token, _) = sessions.create(&account()).unwrap();
        let interval = Duration::from_secs(59 * 60);
        let mut elapsed = interval;
        sessions.advance(interval);
        assert!(sessions.access(&token).is_some());
        while elapsed + interval < SESSION_LIFETIME {
            sessions.advance(interval);
            elapsed += interval;
            assert!(sessions.progress(&token));
        }
        sessions.advance(SESSION_LIFETIME - elapsed);
        assert!(!sessions.progress(&token));
        assert!(sessions.access(&token).is_none());
        assert!(!sessions.sessions.lock().unwrap().contains_key(&token));
    }

    #[test]
    fn usernames_are_restricted_to_safe_characters() {
        assert!(validate_username("user-2").is_ok());
        assert!(validate_username("no spaces").is_err());
        assert!(validate_username("ab").is_err());
    }
}
