import streamlit as st
import socket
import json
import threading
from pathlib import Path
from utils import *

HOST = '127.0.0.1'
PORT = 5000

# Sử dụng biến toàn cục (Global) thay cho Session State bên trong Thread để tránh mất ngữ cảnh
if "GLOBAL_LOGS" not in globals():
    global GLOBAL_LOGS
    GLOBAL_LOGS = ["[START] Hệ thống sẵn sàng kích hoạt..."]

if "SERVER_ACTIVE" not in globals():
    global SERVER_ACTIVE
    SERVER_ACTIVE = False

if "RECEIVED_DATA_STORE" not in globals():
    global RECEIVED_DATA_STORE
    RECEIVED_DATA_STORE = None

st.set_page_config(page_title="Hệ thống chấm điểm - Receiver", page_icon="📥", layout="centered")
st.title("📥 Hệ Thống Nhận Bài Chấm Điểm - Receiver")
st.caption("Đề tài 6: Luồng xử lý kiểm tra tính toàn vẹn và giải mã file bài tập lớn")

# Khởi tạo trạng thái giao diện hiển thị
if "server_running" not in st.session_state:
    st.session_state.server_running = False

# Nút điều khiển máy chủ
col1, col2 = st.columns(2)
with col1:
    if st.button("🟢 Bật Máy Chủ Nhận Bài", type="primary", disabled=st.session_state.server_running):
        st.session_state.server_running = True
        globals()["SERVER_ACTIVE"] = True
        globals()["GLOBAL_LOGS"] = ["[START] Máy chủ bắt đầu lắng nghe trên cổng ngầm..."]
        globals()["RECEIVED_DATA_STORE"] = None
        st.rerun()
with col2:
    if st.button("🔴 Tắt Máy Chủ", type="secondary", disabled=not st.session_state.server_running):
        st.session_state.server_running = False
        globals()["SERVER_ACTIVE"] = False
        st.rerun()

# Hàm chạy Socket Server ngầm độc lập (Tuyệt đối KHÔNG dùng st.session_state ở đây)
def socket_server_thread():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((HOST, PORT))
        server.listen(1)
        server.settimeout(1.0)
        
        while globals()["SERVER_ACTIVE"]:
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
                
            globals()["GLOBAL_LOGS"].append(f"[RECEIVER] Đã kết nối thành công với địa chỉ: {addr}")
            fs = conn.makefile('rw', encoding='utf-8')
            
            try:
                # --- LUỒNG 1: HANDSHAKE ---
                msg = fs.readline().strip()
                if msg == "Hello!":
                    globals()["GLOBAL_LOGS"].append("[RECEIVER - LUỒNG 1] Nhận lệnh 'Hello!', phản hồi 'Ready!'")
                    fs.write("Ready!\n")
                    fs.flush()
                else:
                    conn.close()
                    break

                # --- LUỒNG 2: XÁC THỰC & TRAO KHÓA ---
                meta_packet = json.loads(fs.readline().strip())
                metadata = meta_packet["metadata"].encode()
                meta_sig = from_b64(meta_packet["meta_sig"])
                enc_session_key = from_b64(meta_packet["enc_key"])
                
                if not rsa_verify("sender_public.pem", metadata, meta_sig):
                    globals()["GLOBAL_LOGS"].append("[RECEIVER - LUỒNG 2] ❌ LỖI: Sai chữ ký số Metadata!")
                    fs.write("NACK\n")
                    fs.flush()
                    conn.close()
                    break
                
                globals()["GLOBAL_LOGS"].append("[RECEIVER - LUỒNG 2] ✅ Chữ ký số Metadata hợp lệ.")
                session_key = rsa_decrypt("receiver_private.pem", enc_session_key)

                # --- LUỒNG 3 & 4: MÃ HÓA & KIỂM TRA TOÀN VẸN ---
                received_data = b""
                all_valid = True
                
                for i in range(3):
                    packet = json.loads(fs.readline().strip())
                    iv = from_b64(packet["iv"])
                    cipher = from_b64(packet["cipher"])
                    recv_hash = from_b64(packet["hash"])
                    sig = from_b64(packet["sig"])
                    
                    hash_data = iv + cipher
                    if hash_sha512(hash_data).digest() != recv_hash or not rsa_verify("sender_public.pem", hash_data, sig):
                        globals()["GLOBAL_LOGS"].append(f"[RECEIVER - LUỒNG 4] ❌ LỖI: Phần {i+1} lỗi toàn vẹn/chữ ký!")
                        all_valid = False
                        break
                        
                    received_data += des_decrypt(session_key, iv, cipher)
                    globals()["GLOBAL_LOGS"].append(f"[RECEIVER] ✅ Đã nhận và giải mã phần {i+1}/3")

                if all_valid:
                    output_file = "received_assignment.txt"
                    Path(output_file).write_bytes(received_data)
                    globals()["GLOBAL_LOGS"].append(f"[RECEIVER] 📂 Đã lưu bài tập vào file '{output_file}'")
                    globals()["RECEIVED_DATA_STORE"] = received_data.decode(errors='ignore')
                    fs.write("ACK\n")
                else:
                    fs.write("NACK\n")
                fs.flush()

            except Exception as e:
                globals()["GLOBAL_LOGS"].append(f"[LỖI XỬ LÝ]: {e}")
            finally:
                conn.close()
                break
    except Exception as e:
        globals()["GLOBAL_LOGS"].append(f"[LỖI HỆ THỐNG]: {e}")
    finally:
        server.close()

# Kích hoạt luồng chạy ngầm nếu bật máy chủ
if st.session_state.server_running:
    st.info(f"🖥️ Máy chủ đang mở tại cổng **{PORT}**... Đang chờ kết nối từ Giảng viên...")
    
    current_threads = [t.name for t in threading.enumerate()]
    if "socket_server_job" not in current_threads:
        t = threading.Thread(target=socket_server_thread, name="socket_server_job", daemon=True)
        t.start()

# Hiển thị Log thời gian thực từ biến toàn cục lên Web
st.subheader("Nhật ký hệ thống nhận bài")
st.code("\n".join(globals()["GLOBAL_LOGS"]), language="text")

if globals()["RECEIVED_DATA_STORE"]:
    st.success("🎉 Hệ thống đã nhận bài và giải mã thành công hoàn toàn!")
    with st.expander("📄 Click để xem nội dung bài tập lớn nhận được:"):
        st.text(globals()["RECEIVED_DATA_STORE"])

# Nút bổ trợ bắt buộc giao diện vẽ lại (re-render) dữ liệu mới
if st.session_state.server_running:
    st.button("🔄 Cập nhật/Làm mới trạng thái nhận")