//! Separate, non-default disconnected guest acceptance executable.
//! This does not change the production administrator command dispatch.
#[allow(dead_code)]
#[path = "gateway_provision.rs"]
mod provision;

fn main() {
    if let Err(e) = provision::guest_lease_fixture_entry() {
        eprintln!("error[GW-CI-LEASE]: {e}");
        std::process::exit(1);
    }
}
