mod driver;
mod policy;
fn main() {
    std::process::exit(driver::entry(false))
}
