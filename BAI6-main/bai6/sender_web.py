import streamlit as st
import socket
import json
import time
from Crypto.Random import get_random_bytes
from pathlib import Path
from utils import *

HOST = '127.0.0.1'
PORT = 5000

st.set_page_config(page_title="Giảng viên - Gửi bài tập lớn", page_icon="📤", layout="centered")
st.title("📤 Hệ Thống Gửi Bài Tập Lớn - Sender")
st.caption("Đề tài 6: Gửi bài tập chia thành nhiều phần (DES + RSA 1024-bit + SHA-512)")

st.subheader("1. Chuẩn bị File")
uploaded_file = st.file_uploader("Chọn file bài tập lớn để gửi:", type=["txt", "pdf", "docx"])

if uploaded_file is not None:
    content = uploaded_file.read()
    file_name = uploaded_file.name
    st.info(f"📁 Đã nạp file: **{file_name}** ({len(content)} bytes). Sẵn sàng mã hóa.")

    st.subheader("2. Tiến hành truyền dữ liệu")
    if st.button("🚀 Bắt đầu gửi đến Hệ thống chấm điểm", type="primary"):
        progress_bar = st.progress(0)
        
        sender_logs = ["[START] Khởi chạy luồng gửi dữ liệu..."]
        log_area = st.code("\n".join(sender_logs), language="text")
        
        def write_sender_log(text):
            sender_logs.append(text)
            log_area.code("\n".join(sender_logs), language="text")

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.connect((HOST, PORT))
            write_sender_log(f"[SENDER] Kết nối thành công tới cổng {PORT}.")
            fs = s.makefile('rw', encoding='utf-8')
            
            # --- LUỒNG 1: HANDSHAKE ---
            write_sender_log("[SENDER - LUỒNG 1] Gửi mã chào: 'Hello!'")
            fs.write("Hello!\n")
            fs.flush()
            
            reply = fs.readline().strip()
            write_sender_log(f"[SENDER - LUỒNG 1] Phản hồi nhận được: '{reply}'")
            
            if reply != "Ready!":
                st.error("❌ Máy chủ đích không phản hồi Ready!")
                s.close()
                st.stop()
            progress_bar.progress(25)

            # --- LUỒNG 2: XÁC THỰC & TRAO KHÓA ---
            session_key = get_random_bytes(8)
            timestamp = str(int(time.time()))
            metadata = f"{file_name}|{timestamp}|3".encode()
            
            meta_sig = rsa_sign("sender_private.pem", metadata)
            enc_session_key = rsa_encrypt("receiver_public.pem", session_key)
            
            meta_packet = {
                "metadata": metadata.decode(),
                "meta_sig": to_b64(meta_sig),
                "enc_key": to_b64(enc_session_key)
            }
            fs.write(json.dumps(meta_packet) + "\n")
            fs.flush()
            write_sender_log("[SENDER - LUỒNG 2] Đã truyền mã hóa khóa đối xứng và Metadata công khai.")
            progress_bar.progress(50)

            # --- LUỒNG 3: MÃ HÓA & TRUYỀN PHẦN DỮ LIỆU CHIA NHỎ ---
            part_size = len(content) // 3
            parts = [content[:part_size], content[part_size:part_size*2], content[part_size*2:]]

            for i, part in enumerate(parts):
                iv = get_random_bytes(8)
                cipher = des_encrypt(session_key, iv, part)
                
                hash_data = iv + cipher
                hash_val = hash_sha512(hash_data).digest()
                sig = rsa_sign("sender_private.pem", hash_data)
                
                packet = {
                    "iv": to_b64(iv),
                    "cipher": to_b64(cipher),
                    "hash": to_b64(hash_val),
                    "sig": to_b64(sig)
                }
                fs.write(json.dumps(packet) + "\n")
                fs.flush()
                write_sender_log(f"[SENDER - LUỒNG 3] Phát thành công gói tin phần {i+1}/3.")
                progress_bar.progress(50 + (i + 1) * 15)
                time.sleep(0.3)

            # --- LUỒNG 4: ĐỢI PHẢN HỒI KẾT QUẢ ---
            result = fs.readline().strip()
            write_sender_log(f"[SENDER - LUỒNG 4] Trạng thái phản hồi cuối từ hệ thống nhận bài: {result}")
            progress_bar.progress(100)

            if result == "ACK":
                st.success(f"🎉 Tuyệt vời! Bài tập lớn '{file_name}' đã được gửi và ký duyệt thành công!")
            else:
                st.error("❌ Hệ thống chấm điểm báo lỗi dữ liệu (NACK).")

        except ConnectionRefusedError:
            st.error("❌ Lỗi: Không thể kết nối. Hãy đảm bảo bạn đã mở Web Receiver (Cổng 8502) và nhấn nút BẬT MÁY CHỦ nhé!")
        except Exception as e:
            st.error(f"❌ Đã xảy ra lỗi đường truyền: {e}")
        finally:
            s.close()
else:
    st.warning("Vui lòng tải tệp bài tập lên.")