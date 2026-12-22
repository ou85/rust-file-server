use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Semaphore, time::Instant};

const WINDOW: Duration = Duration::from_secs(60);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(10);
const PER_IP: usize = 20;
const PER_USERNAME: usize = 5;
const MAX_PEERS: usize = 4096;

pub(super) struct LoginLimits {
    pub(super) readers: Semaphore,
    pub(super) verifiers: Arc<Semaphore>,
    attempts: Mutex<Attempts>,
}

impl Default for LoginLimits {
    fn default() -> Self {
        Self {
            readers: Semaphore::new(16),
            verifiers: Arc::new(Semaphore::new(2)),
            attempts: Mutex::default(),
        }
    }
}

impl LoginLimits {
    pub(super) fn admit_ip(&self, ip: IpAddr) -> bool {
        self.attempts
            .lock()
            .is_ok_and(|mut attempts| attempts.admit_ip(ip, Instant::now()))
    }

    pub(super) fn admit_username(&self, ip: IpAddr, username: &str) -> bool {
        let username = Sha256::digest(username.as_bytes()).into();
        self.attempts
            .lock()
            .is_ok_and(|mut attempts| attempts.admit_username(ip, username, Instant::now()))
    }
}

#[derive(Default)]
struct Attempts {
    peers: HashMap<IpAddr, PeerAttempts>,
    next_cleanup: Option<Instant>,
}

#[derive(Default)]
struct PeerAttempts {
    requests: VecDeque<Instant>,
    usernames: VecDeque<(Instant, [u8; 32])>,
}

impl PeerAttempts {
    fn expire(&mut self, now: Instant) {
        while self.requests.front().is_some_and(|at| now - *at >= WINDOW) {
            self.requests.pop_front();
        }
        while self
            .usernames
            .front()
            .is_some_and(|(at, _)| now - *at >= WINDOW)
        {
            self.usernames.pop_front();
        }
    }
}

impl Attempts {
    fn admit_ip(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.next_cleanup.is_none_or(|deadline| now >= deadline) {
            self.peers.retain(|_, peer| {
                peer.expire(now);
                !peer.requests.is_empty() || !peer.usernames.is_empty()
            });
            self.next_cleanup = Some(now + CLEANUP_INTERVAL);
        }
        // Preserve live quotas under pressure rather than evicting an active peer.
        if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&ip) {
            return false;
        }
        let peer = self.peers.entry(ip).or_default();
        peer.expire(now);
        if peer.requests.len() >= PER_IP {
            return false;
        }
        peer.requests.push_back(now);
        true
    }

    fn admit_username(&mut self, ip: IpAddr, username: [u8; 32], now: Instant) -> bool {
        let Some(peer) = self.peers.get_mut(&ip) else {
            return false;
        };
        peer.expire(now);
        // Body reads may delay verification across an IP request window.
        if peer.usernames.len() >= PER_IP
            || peer
                .usernames
                .iter()
                .filter(|(_, key)| *key == username)
                .count()
                >= PER_USERNAME
        {
            return false;
        }
        peer.usernames.push_back((now, username));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn quotas_use_rolling_windows_for_requests_and_verification_attempts() {
        let mut attempts = Attempts::default();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let now = Instant::now();
        let delayed = now + Duration::from_secs(9);
        for _ in 0..PER_IP {
            assert!(attempts.admit_ip(ip, now));
        }
        for number in 0..PER_IP {
            let username = [number as u8 / PER_USERNAME as u8; 32];
            if number == PER_USERNAME {
                assert!(!attempts.admit_username(ip, [0; 32], delayed));
            }
            assert!(attempts.admit_username(ip, username, delayed));
        }
        assert!(!attempts.admit_ip(ip, now + WINDOW - Duration::from_secs(1)));
        assert!(attempts.admit_ip(ip, now + WINDOW));
        assert!(!attempts.admit_username(ip, [9; 32], now + WINDOW));
        assert!(attempts.admit_username(ip, [0; 32], delayed + WINDOW));
    }

    #[test]
    fn active_peers_are_bounded_and_old_records_are_reclaimed() {
        let mut attempts = Attempts::default();
        let now = Instant::now();
        for number in 0..MAX_PEERS {
            assert!(attempts.admit_ip(Ipv4Addr::from(number as u32).into(), now));
        }
        let extra = Ipv4Addr::from(MAX_PEERS as u32).into();
        assert!(!attempts.admit_ip(extra, now));
        assert_eq!(attempts.peers.len(), MAX_PEERS);
        assert!(attempts.admit_ip(extra, now + WINDOW));
        assert_eq!(attempts.peers.len(), 1);
    }
}
