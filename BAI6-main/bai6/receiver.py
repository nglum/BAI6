import socket
import json
from pathlib import Path
from utils import *

HOST = '127.0.0.1'
PORT = 5000  # Cổng mặc định

def main():
    global PORT
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    
    # Cơ chế chống treo cổng và tự động đổi cổng nếu bị chiếm
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    while True:
        try:
            server.bind((HOST, PORT))
            break
        except OSError:
            PORT += 1  # Nếu trùng, tự tăng cổng lên (5001, 5002...)

    server.listen(1)
    print(f"[RECEIVER] Dang mo cong cho phan mem cham diem tai PORT: {PORT}...")
    print("[RECEIVER] Dang cho giảng viên (Sender) ket noi...")
    
    try:
        conn, addr = server.accept()
        print(f"[RECEIVER] Da ket noi voi Sender tai dia chi: {addr}")
        fs = conn.makefile('rw', encoding='utf-8')

        # --- LUỒNG XỬ LÝ 1: HANDSHAKE ---
        msg = fs.readline().strip()
        if msg == "Hello!":
            print("[RECEIVER - LUONG 1] Nhan 'Hello!', phan hoi 'Ready!'")
            fs.write("Ready!\n")
            fs.flush()
        else:
            print("[RECEIVER] Handshake that bai!")
            return

        # --- LUỒNG XỬ LÝ 2: XÁC THỰC & TRAO KHÓA ---
        meta_packet = json.loads(fs.readline().strip())
        metadata = meta_packet["metadata"].encode()
        meta_sig = from_b64(meta_packet["meta_sig"])
        enc_session_key = from_b64(meta_packet["enc_key"])
        
        # Kiểm tra chữ ký số của metadata (RSA/SHA-512)
        if not rsa_verify("sender_public.pem", metadata, meta_sig):
            print("[RECEIVER - LUONG 2] Error! Chu ky metadata KHONG hop le!")
            return
        print("[RECEIVER - LUONG 2] Xac thuc chu ky metadata thanh cong.")
        print(f" -> Thong tin nhan: {meta_packet['metadata']}")
        
        # Giải mã Session Key (RSA 1024-bit PKCS#1 v1.5)
        session_key = rsa_decrypt("receiver_private.pem", enc_session_key)
        print("[RECEIVER - LUONG 2] Giai ma va nhan Session Key thanh cong.")
        
        # --- LUỒNG XỬ LÝ 3 & 4: MÃ HÓA & KIỂM TRA TOÀN VẸN ---
        received_data = b""
        all_valid = True
        
        for i in range(3):
            packet = json.loads(fs.readline().strip())
            iv = from_b64(packet["iv"])
            cipher = from_b64(packet["cipher"])
            recv_hash = from_b64(packet["hash"])
            sig = from_b64(packet["sig"])
            
            # Kiểm tra tính toàn vẹn từng phần: SHA-512(IV || ciphertext)
            hash_data = iv + cipher
            if hash_sha512(hash_data).digest() != recv_hash:
                print(f"[RECEIVER - LUONG 4] Loi Integrity (Hash) o phan {i+1}!")
                all_valid = False
                break
                
            # Kiểm tra chữ ký số từng phần (RSA/SHA-512)
            if not rsa_verify("sender_public.pem", hash_data, sig):
                print(f"[RECEIVER - LUONG 4] Loi chu ky so o phan {i+1}!")
                all_valid = False
                break
                
            # Giải mã từng phần bằng DES
            decrypted_part = des_decrypt(session_key, iv, cipher)
            received_data += decrypted_part
            print(f"[RECEIVER - LUONG 4] Kiem tra va giai ma thanh cong phan {i+1}/3")

        # --- ĐÁP ỨNG KẾT QUẢ ACK/NACK ---
        if all_valid:
            # Ghép và lưu file assignment.txt
            Path("received_assignment.txt").write_bytes(received_data)
            print("[RECEIVER] Da luu va ghep file thanh cong vao: 'received_assignment.txt'")
            fs.write("ACK\n")  # Gửi ACK tới Người gửi
        else:
            print("[RECEIVER] Tu choi file do loi toan ven hoac chu ky!")
            fs.write("NACK\n") # Gửi NACK tới Người gửi
            
        fs.flush()
    finally:
        conn.close()
        server.close()

if __name__ == "__main__":
    main()