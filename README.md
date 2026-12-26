# DT007 – Trình xác minh chuỗi chứng thư số và chính sách thuật toán

## Khởi động trên Windows

Mở PowerShell trong thư mục chứa `app.py`. Dùng Python 3.12 trở lên.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Mở [trang chủ](http://127.0.0.1:5000/) để kiểm tra tên miền hoặc [phòng Demo](http://127.0.0.1:5000/demo) để chạy 14 tình huống cục bộ. Phòng Demo cần các tệp trong `experiments/`.

## Dòng lệnh

```powershell
.\.venv\Scripts\python.exe main.py
.\.venv\Scripts\python.exe main.py example.com
.\.venv\Scripts\python.exe main.py example.com --advanced
```

Lệnh đầu đọc dữ liệu CT cục bộ. Kiểm tra tên miền thực cần kết nối Internet và kho chứng thư tin cậy của hệ điều hành. Chế độ nâng cao dùng khóa công khai `config/ct_log_list_pubkey.pem` để xác thực danh sách CT trực tuyến.

## Dữ liệu CT

`data/log_list.json` là bản lưu Google Chrome CT Log List v3 dùng cho nghiên cứu, không có chữ ký gốc đi kèm. Xác thực danh sách trực tuyến không xác thực hồi tố bản lưu. Quyền phân phối lại bản lưu chưa được xác nhận. Xem [chính sách của Google](https://github.com/GoogleChrome/CertificateTransparency/blob/main/log_lists.md) về phạm vi nghiên cứu và hạn chế áp dụng chính sách CT trong các ứng dụng TLS khác.
