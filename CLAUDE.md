# CLAUDE.md — Hướng dẫn cho Claude Code

> Đọc file này TRƯỚC KHI viết code. Nó là "bộ nhớ dự án": ngữ cảnh, quy ước, trạng thái, và việc cần làm.

## Dự án là gì
**VEC (Verifiable Execution Chain)** — gắn cho mỗi *request* một chuỗi bằng chứng có chữ ký số đi xuyên qua các node trung gian (`client → middle → backend`), để chứng minh được request gốc là gì, đi qua node nào, **node nào đã sửa**, và lưu vào một **Merkle transparency log** chống giả mạo.

Đề tài cho một cuộc thi an ninh mạng. Hai tài liệu nguồn là chân lý, ĐỪNG mâu thuẫn với chúng:
- `VEC_Design_Document.md` — vấn đề, threat model, kiến trúc, so sánh prior art, scope.
- `VEC_Workflow.md` — workflow vận hành chi tiết theo Phase 0–5 + từ điển dữ liệu (§10) + ánh xạ module (§11). **Mỗi module ghi rõ nó hiện thực Phase nào.**

## Phạm vi (đã chốt — đừng mở rộng)
- **Trong phạm vi (làm thật):** signed chain (Ed25519), continuity check, forwarder policy, Merkle log + checkpoint, anti-replay, incident response.
- **Mô phỏng:** attestation (TEE) là **stub phần mềm** — KHÔNG cần SGX/SEV thật. Giữ đúng *workflow* attest-1-lần-mỗi-session.
- **Ngoài phạm vi (đừng làm):** zkVM/execution proof, chống side-channel, DoS, xử lý lộ khóa.

## Trạng thái code
| File | Trạng thái |
|---|---|
| `vec/crypto.py` | ✅ HOÀN CHỈNH — đừng sửa trừ khi cần. Ed25519 + SHA-256 + canonical JSON. |
| `vec/chain.py` | ✅ HOÀN CHỈNH — Link (có `session_id`), Node, Envelope, build_chain. |
| `vec/merkle.py` | ✅ HOÀN CHỈNH — Merkle append-only + inclusion proof + tamper helper. |
| `vec/registry.py` | 🟡 STUB — điền theo TODO. |
| `vec/attestation.py` | 🟡 STUB. |
| `vec/log_service.py` | 🟡 STUB. |
| `vec/verifier.py` | 🟡 STUB — **trọng tâm**, thuật toán 6 bước. |
| `vec/incident.py` | 🟡 STUB. |
| `demo.py` | 🟡 STUB — 5 kịch bản CLI. |
| `web/` | 🟡 SPEC — xem `web/README.md`. |
| `tests/` | 🟡 SPEC — xem `tests/README.md`. |

## Quy ước code
- Python 3.11+, type hints đầy đủ, docstring ngắn gọn cho mỗi public function.
- **Mật mã chỉ qua `vec/crypto.py`** — đừng gọi thẳng thư viện `cryptography` ở nơi khác.
- **Ký cái gì cũng dùng `crypto.canonical(...)`** để serialize trước khi ký (đảm bảo xác định).
- Chữ ký BẤT ĐỐI XỨNG (Ed25519), KHÔNG dùng HMAC — non-repudiation phụ thuộc điều này (Design Doc §5).
- Không thêm dependency ngoài `requirements.txt` nếu không cần.
- Mỗi STUB đã có chữ ký hàm + hợp đồng (contract) cố định; chỉ điền thân, đừng đổi signature.

## Git / GitHub
- Theo `GIT.md`: sau MỖI task trong TASKS.md mà đạt tiêu chí → tạo 1 commit (Conventional Commits) rồi `git push`.
- CI ở `.github/workflows/ci.yml` tự chạy `pytest` mỗi lần push — push mà CI đỏ thì sửa ngay.
- KHÔNG BAO GIỜ commit khóa private / `.pem` / `.key` / thư mục `keys/` (đã chặn trong `.gitignore`).

## Định nghĩa "xong"
1. `pytest -q` xanh; mỗi dòng bảng threat (§4.4 Design Doc) có ít nhất 1 test.
2. `python demo.py` chạy đủ 5 kịch bản, in verdict đúng, **chỉ mặt đúng node** bị sửa.
3. `python web/server.py` mở được trang trực quan hóa chuỗi + log; node bị sửa tô đỏ khớp verdict.

## Bắt đầu từ đâu
Theo **`TASKS.md`** đúng thứ tự — mỗi task có tiêu chí kiểm tra ngay. Luôn chạy smoke test/pytest sau mỗi module trước khi sang module sau.
