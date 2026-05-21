from Crypto.Cipher import DES, PKCS1_v1_5 as RSA_Cipher
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA512
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad
from pathlib import Path
import base64

# --- MA HOA DES ---
def des_encrypt(key, iv, data):
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return cipher.encrypt(pad(data, DES.block_size))

def des_decrypt(key, iv, ciphertext):
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), DES.block_size)

# --- HASH SHA-512 ---
def hash_sha512(data):
    return SHA512.new(data)

# --- RSA 1024-bit (PKCS#1 v1.5) ---
def rsa_encrypt(public_key_path, data):
    key = RSA.import_key(Path(public_key_path).read_bytes())
    cipher = RSA_Cipher.new(key)
    return cipher.encrypt(data)

def rsa_decrypt(private_key_path, encrypted_data):
    key = RSA.import_key(Path(private_key_path).read_bytes())
    cipher = RSA_Cipher.new(key)
    return cipher.decrypt(encrypted_data, None)

def rsa_sign(private_key_path, data):
    key = RSA.import_key(Path(private_key_path).read_bytes())
    h = hash_sha512(data)
    return pkcs1_15.new(key).sign(h)

def rsa_verify(public_key_path, data, signature):
    key = RSA.import_key(Path(public_key_path).read_bytes())
    h = hash_sha512(data)
    try:
        pkcs1_15.new(key).verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False

# --- BASE64 UTILS ---
def to_b64(data):
    return base64.b64encode(data).decode('utf-8')

def from_b64(b64_str):
    return base64.b64decode(b64_str)