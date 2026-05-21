import socket
import json
import time
from Crypto.Random import get_random_bytes
from pathlib import Path
from utils import *

HOST = '127.0.0.1'
PORT = 5000  # Thay đổi cổng này trùng với cổng Receiver thông báo nếu có tự động tăng

def main():
    file_path = "assignment.txt"
    if not Path(file_path).exists():
        print(f"[SENDER] Error! Khong tim thay file '{file_path}'. Vui long tao file nay truoc.")
        return

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.connect((HOST, PORT))
    except ConnectionRefusedError:
        print(f"[SENDER] Error! Khong the ket noi toi Receiver o cong {PORT}. Ban da bat receiver.py chua?")
        print("Mao hiem: Neu Receiver tu doi cong, hay kiem tra ben Terminal cua Receiver xem dang la cong may va sua bien PORT o dau file sender.py nhe!")
        return

    fs = s.makefile('rw', encoding='utf-8')
    print(f"[SENDER] Da ket noi den he thong cham diem (Port {PORT}).")
    
    try:
        # --- LUỒNG XỬ LÝ 1: HANDSHAKE ---
        print("[SENDER - LUONG 1] Gui 'Hello!'")
        fs.write("Hello!\n")
        fs.flush()
        
        reply = fs.readline().strip()
        print(f"[SENDER - LUONG 1] Nhan phan hoi: '{reply}'")
        if reply != "Ready!":
            return

        # --- LUỒNG XỬ LÝ 2: XÁC THỰC & TRAO KHÓA ---
        session_key = get_random_bytes(8)  # Khóa DES (8 bytes)
        timestamp = str(int(time.time()))
        metadata = f"{file_path}|{timestamp}|3".encode()
        
        # Ký số tên file + timestamp + số phần bằng RSA/SHA-512
        meta_sig = rsa_sign("sender_private.pem", metadata)
        # Mã hóa SessionKey bằng RSA 1024-bit (PKCS#1 v1.5)
        enc_session_key = rsa_encrypt("receiver_public.pem", session_key)
        
        meta_packet = {
            "metadata": metadata.decode(),
            "meta_sig": to_b64(meta_sig),
            "enc_key": to_b64(enc_session_key)
        }
        fs.write(json.dumps(meta_packet) + "\n")
        fs.flush()
        print("[SENDER - LUONG 2] Da gui metadata kem chu ky va Session Key da ma hoa.")

        # --- LUỒNG XỬ LÝ 3: MÃ HÓA & KIỂM TRA TOÀN VẸN ---
        content = Path(file_path).read_bytes()
        
        # Chia dữ liệu file thành 3 phần bằng nhau
        part_size = len(content) // 3
        parts = [
            content[:part_size],
            content[part_size:part_size*2],
            content[part_size*2:]
        ]

        for i, part in enumerate(parts):
            # Tạo IV cho mỗi phần (DES IV bắt buộc 8 bytes)
            iv = get_random_bytes(8)
            # Mã hóa từng phần bằng DES (CBC mode)
            cipher = des_encrypt(session_key, iv, part)
            
            # Tính toán tính toàn vẹn: SHA-512(IV || ciphertext)
            hash_data = iv + cipher
            hash_val = hash_sha512(hash_data).digest()
            
            # Ký số lên gói tin gửi đi bằng RSA/SHA-512 để đảm bảo không bị giả mạo
            sig = rsa_sign("sender_private.pem", hash_data)
            
            # Đóng gói đúng định dạng JSON đề bài yêu cầu
            packet = {
                "iv": to_b64(iv),
                "cipher": to_b64(cipher),
                "hash": to_b64(hash_val),
                "sig": to_b64(sig)
            }
            fs.write(json.dumps(packet) + "\n")
            fs.flush()
            print(f"[SENDER - LUONG 3] Da gui phan {i+1}/3 thành công.")
            time.sleep(0.2)

        # --- NHẬN PHẢN HỒI ACK/NACK VỀ SENDER ---
        result = fs.readline().strip()
        print(f"[SENDER - LUONG 4] Ket qua phan hoi tu he thong nhan: {result}")
        
    finally:
        s.close()

if __name__ == "__main__":
    main()