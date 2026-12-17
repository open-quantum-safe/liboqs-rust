use oqs::sig::{Algorithm, Sig};

fn main() -> oqs::Result<()> {
    oqs::init();

    let sig = Sig::new(Algorithm::MlDsa65)?;
    let message = b"liboqs-rust ML-DSA example";
    let (public_key, secret_key) = sig.keypair()?;
    let signature = sig.sign(message, &secret_key)?;
    sig.verify(message, &signature, &public_key)?;

    println!("Algorithm: {}", Algorithm::MlDsa65.name());
    println!("Public key: {} bytes", public_key.as_ref().len());
    println!(
        "Signature: {} bytes (verification succeeded)",
        signature.as_ref().len()
    );

    Ok(())
}
