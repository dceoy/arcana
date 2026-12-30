//! Bundles the edge configuration named by the mandatory `ARCANA_EDGE_CONFIG` variable.

use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-env-changed=ARCANA_EDGE_CONFIG");
    let path = env::var("ARCANA_EDGE_CONFIG")
        .expect("ARCANA_EDGE_CONFIG must hold the absolute path of edge.toml");
    println!("cargo:rerun-if-changed={path}");
    let source = fs::read_to_string(&path).expect("ARCANA_EDGE_CONFIG must be readable");
    if let Err(error) = arcana_core::edge_config::EdgeConfig::parse(&source) {
        panic!("invalid edge configuration: {error}");
    }
    let out = env::var("OUT_DIR").expect("cargo sets OUT_DIR");
    fs::write(Path::new(&out).join("edge.toml"), source).expect("OUT_DIR must be writable");
}
