#[path = "../metrics/counter.rs"]
mod counter;
#[path = "driver.rs"]
mod driver;
use counter::observe;

fn main() -> vault_base::Result<()> {
    driver::run()
}
