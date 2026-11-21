mod assert;
mod authenticator;
mod ipc;
mod make_credential;

fn main() {
    println!("Starting linux plugin authenticator");
    let _conn = authenticator::run_server();
    std::thread::park();
}
