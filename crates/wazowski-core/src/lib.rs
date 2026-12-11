//! Shared models and services for Wazowski: the encrypted secret vault, and
//! (in later phases) session definitions and configuration.

pub mod folders;
pub mod process;
pub mod session;
pub mod tmux;
pub mod vault;

pub use session::{
    Auth, FolderMeta, FolderStyle, Protocol, RdpQuality, Session, SessionStore, VncQuality, tree,
};
pub use vault::{EntryInfo, Secret, SecretCategory, Vault, VaultError, preview_slug};
