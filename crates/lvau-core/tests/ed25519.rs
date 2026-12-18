use ed25519_dalek::{Signature, Verifier, VerifyingKey};

#[test]
fn rfc8032_empty_message() {
    let key = VerifyingKey::from_bytes(&[
        215, 90, 152, 1, 130, 177, 10, 183, 213, 75, 254, 211, 201, 100, 7, 58, 14, 225, 114, 243,
        218, 166, 35, 37, 175, 2, 26, 104, 247, 7, 81, 26,
    ])
    .unwrap();
    let signature = Signature::from_bytes(&[
        229, 86, 67, 0, 195, 96, 172, 114, 144, 134, 226, 204, 128, 110, 130, 138, 132, 135, 127,
        30, 184, 229, 217, 116, 216, 115, 224, 101, 34, 73, 1, 85, 95, 184, 130, 21, 144, 163, 59,
        172, 198, 30, 57, 112, 28, 249, 180, 107, 210, 91, 245, 240, 89, 91, 190, 36, 101, 81, 65,
        67, 142, 122, 16, 11,
    ]);
    key.verify(b"", &signature).unwrap();
    assert!(key.verify(b"x", &signature).is_err());
}
