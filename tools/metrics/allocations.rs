mod counter;
mod driver;
use counter::observe;

fn main() -> vault::Result<()> {
    driver::run()
}
