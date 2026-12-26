#![allow(dead_code)] // WIP: engine.rs / report.rs / CLI are not written yet (see HANDOVER.md)
mod ast;
mod binsim;
mod lang;
mod lint;
mod pdg;
mod profile;
mod rules;
mod sandbox;
mod static_sim;
mod trace;
mod util;
fn main() {
    eprintln!("codesim (Rust) is work in progress: see HANDOVER.md");
}
