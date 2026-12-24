# Rust File Server 0.2.0

RFS-041 prepares the 0.2.0 release from `develop` following the RFS-040
security audit and stress testing. Existing RFS2 password and key envelopes
and the encrypted file format remain compatible.

## Changes since 0.1.0

- Master password prompts share the protected terminal input. Post-rotation
  backups contain the new active key generation and are verified and synced
  before the old generation is removed from the active envelope.
- Sessions expire after 60 minutes of inactivity or 24 hours of total lifetime.
  Protected writes recheck authorization before commit. Browser mutations
  require exact origin validation and use session-bound CSRF tokens for
  authenticated requests. Login has per-source limits and a separate
  password-verification concurrency limit.
- `verify --full` checks metadata ownership and folder hierarchy alongside
  blob integrity. The background scrub tracks the published revision across
  renames and moves. Interrupted uploads are cleaned up during runtime,
  with journal records retained when cleanup fails.
- `PUBLIC_ORIGIN` enables HTTPS reverse-proxy mode. The application listens on
  loopback and sets Secure session cookies. The deployment script probes
  the service's actual listening port and preserves the existing data and
  configuration.

## Operations

- See the [README](../README.md) for Caddy and Tailscale Serve setup and
  shared source-IP limits behind a proxy.
- See the [backup and restoration procedure](RFS-040.3d-RESTORE.md) for
  offline backups and post-rotation restoration.
