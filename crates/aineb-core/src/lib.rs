//! aineb-core: the parts of the corporate AINEB engine that a personal, local-first Costorah needs.
//!
//! Copied from muhammedimrans/Costorah_AINEB (aineb/src, commit 18e79fe). Left out on purpose (corporate phase):
//! Entra/Okta identity, SPIFFE, grants, Projects/RBAC, the Raft/FROST revocation cluster, the TLS gateway and console.
//!
//! Changes against the corporate copy are marked `PERSONAL:` in the source.

pub mod audit;
pub mod canary;
pub mod clf;
pub mod cloudproto;
pub mod passkey;
pub mod sealed;
pub mod dlp;
pub mod engine;
pub mod httpx;
pub mod lazy;
pub mod mcp;
pub mod strictjson;
pub mod taint;
