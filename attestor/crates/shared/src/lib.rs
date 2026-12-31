//! Shared types, traits, implementations for the Attestor backend.

pub mod account_service;
pub mod account_service_http;
pub mod agent_card;
pub mod agent_storage;
pub mod attestor_tls;
pub mod auth;
pub mod avatar;
pub mod broker;
pub mod broker_http;
pub mod broker_mocks;
pub mod chain;
pub mod clock;
pub mod commits;
pub mod config;
pub mod credentials_repo;
pub mod crypto;
pub mod data_key;
pub mod error;
pub mod events;
pub mod events_bus;
pub mod first_data;
pub mod hybrid_kem;
pub mod i_data_validate;
pub mod identity;
pub mod image_attestation;
pub mod jobs;
pub mod kms;
pub mod laps;
pub mod legacy;
pub mod mocks;
pub mod nonce_submit;
pub mod notify;
pub mod oss;
pub mod pinned_tls;
pub mod provider_registry;
pub mod releases;
pub mod repo;
pub mod retired_frameworks;
pub mod retry;
pub mod runtime_creates;
pub mod sandbox;
pub mod sim_chain;
pub mod placements;
pub mod sandbox_ways;
pub mod storage_accounts;
pub mod storage_zg;
pub mod tapp_grpc;
pub mod tee;
pub mod traits;
pub mod types;
pub mod wallet;
pub mod words;

#[cfg(test)]
mod chain_i_data_tests;

pub use config::{Config, Framework, SandboxBroker};
pub use error::{AttestorError, Result};
pub use events::WsEvent;
pub use words::without_addresses;
pub use traits::{
    ChainClient, CryptoModule, DeploymentRepo, EventBus, EventSubscription, IdempotencyStore,
    JobQueue, Lane, SandboxClient, SentUpdate, StaleRunner, StorageClient, Stuck, Tended, Update,
};
pub use types::*;

/// Embedded bootstrap schema. Executed by `repo::connect()` on startup.
pub const SCHEMA_SQL: &str = include_str!("schema.sql");
