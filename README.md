# University IAM – Document Portal

Ứng dụng Flask + SQLite dùng để trình diễn Identity and Access Management trong cổng quản lý tài liệu học phần.

## Khởi chạy trên Windows

1. Cài Python 3.10 trở lên.
2. Giải nén toàn bộ thư mục project.
3. Nhấp đúp `start.bat`.
4. Lần chạy đầu, launcher tạo `.venv` và cài các thư viện trong `requirements.txt`.
5. Mở `http://127.0.0.1:5000`.

Máy cần Internet ở lần đầu để cài Flask, PyOTP, qrcode và cryptography.

## Tài khoản demo

| Vai trò | Username | Password | Học phần |
|---|---|---|---|
| ADMIN | `admin` | `admin` | Toàn hệ thống |
| STUDENT | `sv-an` | `123` | AI101 |
| STUDENT | `sv-minh` | `123` | CS101 |
| LECTURER | `gv-binh` | `123` | AI101 |
| LECTURER | `gv-lan` | `123` | CS101, NET201 |

## Xác thực đa yếu tố (MFA/TOTP)

Mỗi người dùng có thể bật xác minh bằng Microsoft Authenticator. Khi cập nhật từ bản demo cũ dùng mã tĩnh, trạng thái xác minh cũ sẽ được tắt và cần đăng ký Authenticator lại:

1. Đăng nhập và mở **Hồ sơ bảo mật**.
2. Chọn **Thiết lập Authenticator**.
3. Dùng Microsoft Authenticator trên điện thoại, thêm tài khoản loại **Other account** và quét QR trên máy tính. Có thể nhập khóa thiết lập thủ công nếu không quét QR được.
4. Nhập OTP 6 chữ số đang hiển thị trong Authenticator để xác nhận liên kết.
5. Từ lần đăng nhập sau, sau khi nhập mật khẩu, người dùng nhập OTP hiện tại từ Authenticator.

TOTP sử dụng SHA-1, 6 chữ số, chu kỳ 30 giây và chấp nhận cửa sổ thời gian ±1 chu kỳ để xử lý lệch đồng hồ nhỏ. Mã đã dùng trong cùng chu kỳ không được sử dụng lại. Có tối đa 5 lần nhập OTP sai cho một phiên xác minh.

Khóa TOTP được mã hóa trong SQLite bằng Fernet. Khóa mã hóa và khóa ký session được tạo tự động trong thư mục `data/` ở lần chạy đầu, không đưa hai file khóa này vào kho mã nguồn hoặc chia sẻ chúng.

## Chức năng IAM

- Authentication: xác thực username/password.
- MFA: liên kết Microsoft Authenticator bằng TOTP.
- Identity lifecycle: tạo, cập nhật, khóa người dùng.
- RBAC: ánh xạ vai trò STUDENT, LECTURER, ADMIN tới permissions.
- ABAC: giới hạn truy cập theo học phần được gán.
- Session management: xem và thu hồi phiên đăng nhập.
- Audit log: ghi nhận LOGIN, ALLOW/DENY, thao tác tài liệu và quản trị.

## Dữ liệu

SQLite database nằm ở `data/university_iam_demo.sqlite3`. Các khóa local nằm trong `data/totp.key` và `data/session.key`.

Để khôi phục dữ liệu demo ban đầu, dừng server bằng `Ctrl+C`, rồi xóa file database:

```powershell
Remove-Item .\data\university_iam_demo.sqlite3
```

Khởi động lại `start.bat`. Các tài khoản và dữ liệu mẫu được tạo lại. Nếu muốn giữ MFA đã đăng ký thì không xóa database hoặc hai file khóa trong `data/`.

## Chạy thủ công bằng PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe .\app.py
```

Sau đó mở `http://127.0.0.1:5000`.
