//! `arcana-edge`: authenticated webhook ingress in front of the primary queue.

pub mod ingress;

#[cfg(target_arch = "wasm32")]
mod worker_entry;
