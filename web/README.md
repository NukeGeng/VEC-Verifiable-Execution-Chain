# Web UI — Spec trực quan hóa chuỗi & log

> Claude Code hiện thực theo spec này. Mục tiêu: một trang web demo "ăn ảnh" trước giám khảo, trực quan hóa **chuỗi link** và **Merkle log**, chạy được 5 kịch bản và **highlight node bị sửa**.

## Kiến trúc
- **Backend:** `web/server.py` — Flask (nhẹ). Tái dùng `vec.*` (KHÔNG viết lại logic). Mỗi endpoint chạy 1 kịch bản và trả JSON (chuỗi link + verdict + trạng thái log).
- **Frontend:** `web/static/index.html` (+ `app.js`, `style.css`) — một trang, gọi API, vẽ chuỗi và log.
- **State:** khi chạy trực tiếp, server dùng SQLite tại `.vec/vec.sqlite3`; đặt
  `VEC_DB_PATH` để đổi vị trí. Keys, attested session, replay claims, records và
  checkpoints được giữ qua restart. WSGI export `web.server:app` cũng dùng
  database này; chỉ `create_app()` không truyền `DATABASE` mới dùng state tạm.

## API (backend trả JSON, không trả HTML)
| Method | Endpoint | Trả về |
|---|---|---|
| POST | `/api/scenario/<1..5>` | `{ scenario, payload, chain:[link...], verdict:{ok,reason,culprit,evidence}, log:{root, size}, anomaly? }` |
| GET | `/api/log` | `{ root, size, leaves:[{request_id, time}] }` |
| GET | `/api/log/proof/<index>` | `{ record, proof:{leaf_index,tree_size,hashes}, checkpoint:{...}, valid:true }` |
| GET | `/api/log/consistency/<old_size>/<new_size>` | `{ old_checkpoint, new_checkpoint, proof:{old_size,new_size,hashes}, valid:true }` |
| POST | `/api/reset` | Reset the local demo trust epoch (disabled outside demo/test mode). |

Inclusion proofs are bound to the exact signed checkpoint `tree_size`. A client
that retains an older checkpoint can use the consistency endpoint to verify that
the newer signed tree is an append-only extension rather than rewritten history.

SQLite commit replay claim, evidence record và checkpoint trong cùng transaction,
đồng thời phát hiện state cục bộ bị sửa. Reset tăng trust-epoch generation nên
worker còn giữ Env cũ sẽ bị từ chối ghi. Tuy nhiên, nếu mọi evidence mới hơn
(history, log, checkpoint và generation) bị rollback/xóa đồng bộ thành một
snapshot cũ nhưng tự nhất quán thì máy chủ đơn lẻ không thể tự nhận ra;
deployment thực tế cần publish/pin checkpoint ở một witness độc lập.

Các endpoint thay đổi state chỉ nhận POST. Reset chỉ bật trong demo/test mode và
tạo một trust epoch mới (keys, replay state và log cũ đều bị xóa cục bộ). Worker
khác còn giữ epoch cũ trả `409 retryable` một lần, tự reload rồi nhận request mới.

Mỗi `link` serialize qua `Link.to_record()`; thêm `verified: bool` và `role` (client/middle/backend) để frontend tô màu.

## Yêu cầu hiển thị (Frontend)
1. **Dải chuỗi (chain strip):** mỗi node là một card xếp ngang `client → middle → backend`, hiện `node_id`, `input_hash`/`output_hash` (rút gọn 8 ký tự), counter, ✔/�’✘ chữ ký.
2. **Highlight thủ phạm:** node/hop bị verdict khoanh vùng tô **đỏ**, kèm nhãn mã lỗi (`NODE_TAMPER`, `TAMPER_HOP`…). Node hợp lệ tô **xanh**.
3. **Bảng diff:** với kịch bản sửa, hiện payload gốc vs payload đến backend, làm nổi phần khác.
4. **Merkle log panel:** vẽ cây Merkle (hoặc danh sách leaf + root hash). Nút "Tamper log" → gọi lại API kịch bản 5 → hiện root **đổi** + cảnh báo `LOG_TAMPER`.
5. **Nút chạy từng kịch bản (1–5)** + ô log sự kiện (hiện AnomalyEvent đã ký khi FAIL).
6. **Không phụ thuộc framework nặng** — vanilla JS hoặc một thư viện vẽ nhẹ là đủ; ưu tiên chạy offline.

## Tiêu chí "xong"
- Mở `http://localhost:5000`, bấm từng kịch bản, thấy chuỗi vẽ ra và **đúng node bị tô đỏ** khớp verdict của backend.
- Kịch bản 5 cho thấy root log đổi sau khi tamper.
