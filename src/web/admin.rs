use super::error::{ApiError, ApiResult};
use crate::domain::{UserAccount, UserRole, UserUpdate};

pub(crate) fn editable(user: &UserAccount) -> ApiResult<()> {
    if user.deletion_pending {
        return Err(ApiError::Conflict("Account deletion is pending"));
    }
    Ok(())
}

// The caller holds its account lock through authorization, check and commit.
fn protect_admin(users: &[UserAccount], user: &UserAccount) -> ApiResult<()> {
    if user.role == UserRole::Admin
        && user.active
        && !users.iter().any(|other| {
            other.id != user.id
                && other.active
                && !other.deletion_pending
                && other.role == UserRole::Admin
        })
    {
        return Err(ApiError::Conflict(
            "At least one active administrator is required",
        ));
    }
    Ok(())
}

// Password updates carry a PHC hash prepared outside the account lock.
pub(crate) fn apply_update(
    actor: &UserAccount,
    user: &mut UserAccount,
    users: &[UserAccount],
    update: UserUpdate,
) -> ApiResult<bool> {
    editable(user)?;
    match update {
        UserUpdate::Active(active) => {
            if !active && actor.id == user.id {
                return Err(ApiError::Forbidden);
            }
            if user.active == active {
                return Ok(false);
            }
            if !active {
                protect_admin(users, user)?;
            }
            user.active = active;
        }
        UserUpdate::Role(role) => {
            if user.role == role {
                return Ok(false);
            }
            protect_admin(users, user)?;
            user.role = role;
        }
        UserUpdate::Password(hash) => {
            user.password_hash = hash;
            user.password_change_required = true;
        }
    }
    Ok(true)
}

pub(crate) fn mark_deletion(
    actor: &UserAccount,
    user: &mut UserAccount,
    users: &[UserAccount],
    confirmation: &str,
) -> ApiResult<bool> {
    if actor.id == user.id {
        return Err(ApiError::Forbidden);
    }
    if user.username != confirmation {
        return Err(ApiError::BadRequest("Username does not match".into()));
    }
    if user.deletion_pending {
        return Ok(false);
    }
    protect_admin(users, user)?;
    user.active = false;
    user.deletion_pending = true;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin(id: &str) -> UserAccount {
        UserAccount {
            id: id.into(),
            username: id.into(),
            role: UserRole::Admin,
            active: true,
            deletion_pending: false,
            auth_version: 1,
            password_change_required: false,
            password_hash: String::new(),
            encrypted_data_key: String::new(),
        }
    }

    #[test]
    fn protects_last_administrator_and_requires_deletion_confirmation() {
        let mut user = admin("target");
        let actor = admin("actor");
        assert!(apply_update(&actor, &mut user, &[], UserUpdate::Role(UserRole::User)).is_err());
        assert!(mark_deletion(&actor, &mut user, std::slice::from_ref(&actor), "wrong").is_err());
        assert!(user.active && !user.deletion_pending);
        assert!(mark_deletion(&actor, &mut user, std::slice::from_ref(&actor), "target").unwrap());
        assert!(!user.active && user.deletion_pending);
        assert!(!mark_deletion(&actor, &mut user, &[], "target").unwrap());
    }
}
