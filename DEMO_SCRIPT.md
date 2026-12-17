# Kịch bản trình diễn University IAM

## 1. Authentication và MFA/TOTP
1. Đăng nhập `sv-an` / `123`.
2. Mở Hồ sơ bảo mật → Thiết lập Authenticator.
3. Trên Microsoft Authenticator, nhấn `+` → Other account → quét QR trên màn hình máy tính.
4. Nhập OTP 6 chữ số từ điện thoại để xác nhận liên kết.
5. Đăng xuất, đăng nhập lại `sv-an` / `123`, sau đó nhập OTP hiện tại từ Authenticator.

**Thông điệp:** mật khẩu xác minh yếu tố knowledge; ứng dụng Authenticator là yếu tố possession. TOTP thay đổi định kỳ, thường sau 30 giây.

## 2. RBAC
1. Đăng nhập `admin` / `admin`.
2. Mở Vai trò & quyền, quan sát permissions của STUDENT, LECTURER, ADMIN.
3. Tạm bỏ `document.read` khỏi STUDENT, lưu lại.
4. Đăng nhập `sv-an`, thử mở tài liệu; hệ thống từ chối.
5. Đăng nhập admin, khôi phục `document.read`.

**Thông điệp:** vai trò quyết định nhóm hành động mà người dùng được phép thực hiện.

## 3. ABAC theo học phần
1. Đăng nhập `sv-an`; mở tài liệu AI101 và thử tài liệu CS101.
2. Đăng nhập `gv-binh`; tải tài liệu lên AI101.

**Thông điệp:** quyết định truy cập còn phụ thuộc thuộc tính/quan hệ học phần, không chỉ role.

## 4. Identity lifecycle
1. Đăng nhập admin → Người dùng → tạo `sv-test`, role STUDENT, học phần AI101.
2. Thay đổi học phần sang CS101.
3. Khóa tài khoản và thử đăng nhập.

**Thông điệp:** IAM quản lý danh tính từ cấp mới, cập nhật đến vô hiệu hóa.

## 5. Session management và audit
1. Đăng nhập `sv-an` ở cửa sổ thường.
2. Đăng nhập admin ở cửa sổ ẩn danh.
3. Mở Phiên đăng nhập, thu hồi phiên của `sv-an`.
4. Quay lại cửa sổ sinh viên, tải lại trang.
5. Mở Audit log và quan sát các sự kiện LOGIN, DOCUMENT_READ, SESSION_REVOKE.

**Thông điệp:** phiên có thể bị thu hồi tập trung; audit log hỗ trợ giám sát và truy vết.
