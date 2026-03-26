use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use chacha20poly1305::aead::{stream, Aead, AeadMut, OsRng};
use chacha20poly1305::aead::rand_core::RngCore;

fn main() {
    let key = ChaCha20Poly1305::generate_key(&mut OsRng);

    let mut nonce = [0u8; 7];
    OsRng.fill_bytes(&mut nonce);
    
    {
        let aead = ChaCha20Poly1305::new(&key);
        let mut encryptor = stream::EncryptorBE32::from_aead(aead, nonce.as_ref().into());
        let mut img_file = File::open("img.png").unwrap();
        let mut buffer = [0u8; 64 * 1024];

        let mut encrypted_file = OpenOptions::new()
            .append(true)
            .create(true)
            .open("img.encrypted")
            .unwrap();

        loop {
            let read_bytes = img_file.read(&mut buffer).unwrap();

            if read_bytes == 0 {
                break;
            }

            if read_bytes == buffer.len() {
                let encrypted_content = encryptor.encrypt_next(&buffer[..]).unwrap();
                let _ = encrypted_file.write(encrypted_content.as_slice());
            } else {
                let encrypted_content = encryptor.encrypt_last(&buffer[..]).unwrap();
                let _ = encrypted_file.write(encrypted_content.as_slice());
                break;
            }
        }
    }

    {
        let aead = ChaCha20Poly1305::new(&key);
        let mut decryptor = stream::DecryptorBE32::from_aead(aead, nonce.as_ref().into());
        let mut encrypted_img = File::open("img.encrypted").unwrap();
        let mut buffer = [0u8; (64 * 1024) + 16];

        let mut decrypted_file = OpenOptions::new()
            .append(true)
            .create(true)
            .open("decrypted_img.png")
            .unwrap();

        loop {
            let read_bytes = encrypted_img.read(&mut buffer).unwrap();

            if read_bytes == 0 {
                break;
            }

            if read_bytes == buffer.len() {
                let _ = match decryptor.decrypt_next(&buffer[..]) {
                    Ok(content) => decrypted_file.write(content.as_slice()),
                    Err(err) => panic!("error desencriptando: {}", err.to_string())
                };
            } else {
                let decrypted_content = decryptor.decrypt_last(&buffer[..read_bytes]).unwrap();
                let _ = decrypted_file.write(decrypted_content.as_slice());
                break;
            }
        }
    }

    println!("done!")
}
