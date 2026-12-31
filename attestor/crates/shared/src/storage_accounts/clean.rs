//! What the clean-up deletes with: a key of its own in every storage account,
//! which can do nothing else and never leaves the attestor.

use super::checks::{records, said, AccountStorage, AWAY, BROKEN_KEY, KEYMAKER};
use super::rows::{RowWrite, StorageRow};
use crate::account_service::{address_of, cleaner_key_material, AccountError, KeyRole, NewKey};
use crate::agent_storage::{CleanUpKey, Deletion, StorageError};
use crate::types::SealId;
use alloy::primitives::B256;

const STORAGE_AWAY: &str = "the storage service cannot be reached at the moment; try again";

/// How many numbers one request tries when the account service says a key is
/// taken already.
const KEY_TRIES: u32 = 20;

/// The storage service's words for a key that never works again.
fn is_dead(word: &str) -> bool {
    matches!(word, "key_revoked" | "key_not_storage")
}

impl AccountStorage {
    pub(super) async fn cleaner_of(
        &self,
        agent: SealId,
    ) -> Result<Option<CleanUpKey>, StorageError> {
        if self.service.is_none() {
            return Err(StorageError::Off);
        }
        let row = self.store.get(agent).await.map_err(records)?;
        let Some(row) = row.filter(|row| row.account_id.is_some()) else {
            return Ok(None);
        };
        if self.has_a_cleaner(&row) {
            return self.known_cleaner(&row).await.map(Some);
        }
        let secs = self.limits.turn.as_secs() as i64;
        let turn = self.store.take_turn(agent, secs).await.map_err(records)?;
        let Some(turn) = turn else {
            return Err(StorageError::Busy);
        };
        let made = tokio::time::timeout(self.limits.request, self.make_cleaner(agent, &turn.id))
            .await
            .unwrap_or_else(|_| Err(StorageError::Unavailable(AWAY.into())));
        if let Err(error) = self.store.end_turn(agent, &turn.id).await {
            tracing::warn!(error = %error, "storage: the turn stays until it runs out");
        }
        made.map(Some)
    }

    /// Whether there is a key that the storage service has not turned down for
    /// good since this process runs.
    fn has_a_cleaner(&self, row: &StorageRow) -> bool {
        let dead = self.dead_cleaners.lock().unwrap();
        row.cleaner_number > 0 && !row.cleaner_address.is_some_and(|key| dead.contains(&key))
    }

    async fn known_cleaner(&self, row: &StorageRow) -> Result<CleanUpKey, StorageError> {
        let account = row.account_id.clone().expect("a row with an account");
        let private_key = self.cleaner_secret(&account, row.cleaner_number).await?;
        if row.cleaner_address != Some(address_of(&private_key)) {
            tracing::error!("storage: the clean-up's key of a row is not the one it says");
            return Err(StorageError::Unavailable(BROKEN_KEY.into()));
        }
        Ok(CleanUpKey {
            account,
            private_key,
        })
    }

    async fn make_cleaner(&self, agent: SealId, turn: &str) -> Result<CleanUpKey, StorageError> {
        let service = self.service.as_deref().ok_or(StorageError::Off)?;
        let row = self.store.get(agent).await.map_err(records)?;
        let row = row.filter(|row| row.account_id.is_some());
        let row = row.ok_or(StorageError::Busy)?;
        if self.has_a_cleaner(&row) {
            return self.known_cleaner(&row).await;
        }
        let account = row.account_id.expect("a row with an account");
        for number in row.cleaner_number + 1..=row.cleaner_number + KEY_TRIES {
            let private_key = self.cleaner_secret(&account, number).await?;
            let asked = NewKey {
                account_id: account.clone(),
                holder: agent,
                role: KeyRole::Cleaner,
                private_key,
            };
            let address = match service.add_key(&asked).await {
                Ok(added) => added.address,
                Err(AccountError::KeyTaken) => continue,
                Err(error) => return Err(said(&error)),
            };
            let made = RowWrite::Cleaner { number, address };
            return match self.store.write(agent, turn, &made).await {
                Ok(true) => Ok(CleanUpKey {
                    account,
                    private_key,
                }),
                Ok(false) => Err(StorageError::Busy),
                Err(error) => Err(records(error)),
            };
        }
        tracing::error!("storage: every number is a key of the clean-up already");
        Err(StorageError::Unavailable(BROKEN_KEY.into()))
    }

    fn forget_cleaner(&self, key: &CleanUpKey, word: &str) {
        tracing::error!(word = %word, "storage: the clean-up's key works no more; the next pass makes another");
        let dead = address_of(&key.private_key);
        self.dead_cleaners.lock().unwrap().insert(dead);
    }

    async fn cleaner_secret(&self, account: &str, number: u32) -> Result<[u8; 32], StorageError> {
        let material = cleaner_key_material(self.chain_id, self.contract, account, number);
        let secret = self.kms.derive(&material).await;
        secret.map_err(|_| StorageError::Unavailable(KEYMAKER.into()))
    }

    pub(super) async fn delete_with(
        &self,
        key: &CleanUpKey,
        hash: B256,
    ) -> Result<Deletion, StorageError> {
        let service = self.service.as_deref().ok_or(StorageError::Off)?;
        match service.delete_file(&key.private_key, hash).await {
            Ok(Deletion::NotServed(word)) if word == "key_unknown" => {
                tracing::warn!("storage: the clean-up's key is not known there yet");
                Ok(Deletion::NotServed(word))
            }
            Ok(Deletion::NotServed(word)) if word == "limit_delete" => {
                tracing::error!(word = %word, "storage: the clean-up's key may not delete");
                Ok(Deletion::NotServed(word))
            }
            Ok(Deletion::NotServed(word)) if is_dead(&word) => {
                self.forget_cleaner(key, &word);
                Ok(Deletion::NotServed(word))
            }
            Ok(said) => Ok(said),
            Err(error) => {
                tracing::warn!(error = %error, "storage: a file could not be deleted");
                Err(StorageError::Unavailable(STORAGE_AWAY.into()))
            }
        }
    }
}
