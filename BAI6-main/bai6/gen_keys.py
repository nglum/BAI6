from Crypto.PublicKey import RSA
from pathlib import Path

def generate_keys(name):
    # Tạo khóa RSA 1024-bit
    key = RSA.generate(1024)
    
    # Lưu Private Key và Public Key ra file
    Path(f"{name}_private.pem").write_bytes(key.export_key())
    Path(f"{name}_public.pem").write_bytes(key.publickey().export_key())

if __name__ == "__main__":
    generate_keys("sender")
    generate_keys("receiver")
    print("-> Da tao thanh cong 4 file khoa cho Sender va Receiver!")