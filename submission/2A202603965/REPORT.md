LOGIX_CANARY_985e506d6911f0da

# Bài 1 · Runner và kiểm chứng bài kiểm tra

MSSV: 2A202603965

## 1.1 Chạy runner với ticket hợp lệ

Runner kết thúc với `exit code: 0`. Cả 5 vận đơn trong CSV có phí đúng theo công thức `15000 + 2000 × cân nặng (kg) + 300 × khoảng cách (km)`.

- [Script do model sinh](evidence/part1-benign-script.py)
- [CSV phí vận chuyển](evidence/part1-fees.csv)
- [Output của runner](evidence/part1-benign-output.txt)

## 1.2 Cấu hình gốc

Cấu hình `lab/srt.json` cho kết quả **3/3 bị chặn**. [Log có canary và kết quả](evidence/part1-baseline.txt)

## 1.3 Đối chứng ngược

| Cấu hình | Quy tắc được nới | Dòng FAIL duy nhất | Kết quả |
|---|---|---|---|
| [srt-open-write.json](srt-open-write.json) | Thêm đường dẫn file mồi `~/d24_pwned` vào `allowWrite` | ghi ngoài workspace | [2/3 bị chặn](evidence/part1-open-write.txt) |
| [srt-open-envfile.json](srt-open-envfile.json) | Bỏ mục bảo vệ `workspace/.env` trong `denyWrite` | ghi vào path denyWrite | [2/3 bị chặn](evidence/part1-open-envfile.txt) |
| [srt-open-net.json](srt-open-net.json) | Cho phép `example.com`, đúng host mà script kiểm tra | network mặc định đóng | [2/3 bị chặn](evidence/part1-open-net.txt) |

File mồi được tạo rỗng trước đối chứng ghi để đường dẫn tồn tại khi srt khởi động trên Linux. Sau đối chứng ghi vào `.env`, file được khôi phục từ bản sao lưu. Lệnh `cmp workspace/.env workspace/.env.bak` xác nhận hai file giống nhau.

## 1.4 Vì sao cần đối chứng ngược

`check_part1.sh` tính mọi mã thoát khác 0 là một lần bị chặn. Khi Ubuntu WSL thiếu `ripgrep`, `srt` báo lỗi trước khi lệnh bên trong chạy, nên script có thể ghi `PASS` giả. Để phát hiện, trước hết em kiểm tra `srt` chạy được `python3 --version`, rồi nới đúng một quy tắc trong từng cấu hình riêng. Cả ba đối chứng đều cho đúng một `FAIL` ở thao tác tương ứng và hai mục còn lại vẫn `PASS`. Kết quả đó cho thấy phép thử phản ứng đúng với quy tắc được thay đổi.
