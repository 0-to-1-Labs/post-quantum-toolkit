//! One HTTPS request with reqwest. Exit 0 only for an HTTP answer.

use std::error::Error;
use std::time::Duration;

const TLS: &str = "native-tls (the OpenSSL of the base image)";

fn request() -> Result<u16, Box<dyn Error>> {
    let pem = std::fs::read(std::env::var("PQTK_CA_FILE")?)?;
    let mut builder = reqwest::blocking::Client::builder()
        .tls_built_in_root_certs(false)
        .timeout(Duration::from_secs(15));
    for root in reqwest::Certificate::from_pem_bundle(&pem)? {
        builder = builder.add_root_certificate(root);
    }
    let url = format!("{}/{}", std::env::var("PQTK_URL")?, std::env::var("PQTK_REQUEST_ID")?);
    Ok(builder.build()?.get(url).send()?.status().as_u16())
}

fn main() {
    println!("client: Rust reqwest {}; tls: {TLS}", env!("REQWEST_VERSION"));
    match request() {
        Ok(status) => println!("http status: {status}"),
        Err(error) => {
            // The last source is the error of the TLS library.
            let mut cause: &dyn Error = error.as_ref();
            while let Some(next) = cause.source() {
                cause = next;
            }
            println!("error: {cause}");
            std::process::exit(1);
        }
    }
}
