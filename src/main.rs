use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{stream, OsRng};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use std::fs;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

const BUFFER_LEN: usize = 64 * 1024;

fn main() {
    let _ = fs::remove_file("img.encrypted");
    let _ = fs::remove_file("decrypted_img.png");

    let key = XChaCha20Poly1305::generate_key(&mut OsRng);

    // el nonce no es secreto es solo para identificar el cifrado, lo podemos guardar en una
    // base de datos relacional por ejemplo o en un fichero
    let mut nonce = [0u8; 19];
    OsRng.fill_bytes(&mut nonce);
    
    {
        let aead = XChaCha20Poly1305::new(&key);
        let mut encryptor = stream::EncryptorBE32::from_aead(aead, nonce.as_ref().into());
        let mut img_file = File::open("img.png").unwrap();
        let mut buffer = vec![0u8; BUFFER_LEN];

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
                let encrypted_content = encryptor.encrypt_next(buffer.as_slice()).unwrap();
                let _ = encrypted_file.write_all(encrypted_content.as_slice());
                println!("encrypt: read bytes: {}: encrypt next", read_bytes);
            } else {
                let encrypted_content = encryptor.encrypt_last(&buffer[..read_bytes]).unwrap();
                let _ = encrypted_file.write_all(encrypted_content.as_slice());
                println!("encrypt: read bytes: {}: encrypt last", read_bytes);
                break;
            }
        }
    }

    {
        let aead = XChaCha20Poly1305::new(&key);
        let mut decryptor = stream::DecryptorBE32::from_aead(aead, nonce.as_ref().into());
        let mut encrypted_img = File::open("img.encrypted").unwrap();
        // para que se pueda descifrar tiene que leer exactamente
        // los chunks iguales mas 16 bytes extra por el cifrado
        let mut buffer = vec![0u8; BUFFER_LEN + 16]; // importante los ultimos 16 bytes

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
                let content = decryptor.decrypt_next(buffer.as_slice()).unwrap();
                decrypted_file.write_all(content.as_slice()).unwrap();
                println!("decrypt: read bytes: {}: decrypt next", read_bytes);
            } else {
                let decrypted_content = decryptor.decrypt_last(&buffer[..read_bytes]).unwrap();
                let _ = decrypted_file.write_all(decrypted_content.as_slice());
                println!("decrypt: read bytes: {}: decrypt last", read_bytes);
                break;
            }
        }
    }

    println!("done!")
}

fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}