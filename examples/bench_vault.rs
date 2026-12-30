//! Synthetic v1 subprocess for tools/compare.py.
mod benchmark;
use vault::Vault;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    benchmark::run(None)
}
