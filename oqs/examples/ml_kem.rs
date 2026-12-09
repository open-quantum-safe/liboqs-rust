use oqs::kem::{Algorithm, Kem};

fn main() -> oqs::Result<()> {
    oqs::init();

    let kem = Kem::new(Algorithm::MlKem768)?;
    let (public_key, secret_key) = kem.keypair()?;
    let (ciphertext, sender_secret) = kem.encapsulate(&public_key)?;
    let receiver_secret = kem.decapsulate(&secret_key, &ciphertext)?;

    assert_eq!(sender_secret, receiver_secret);

    println!("Algorithm: {}", Algorithm::MlKem768.name());
    println!("Public key: {} bytes", public_key.as_ref().len());
    println!("Ciphertext: {} bytes", ciphertext.as_ref().len());
    println!(
        "Shared secret: {} bytes (match verified)",
        receiver_secret.as_ref().len()
    );

    Ok(())
}
