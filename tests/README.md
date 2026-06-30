# Tests — Kế hoạch kiểm thử

> Claude Code viết test trong `tests/` dùng `pytest`. Mỗi cơ chế bảo vệ phải có ít nhất 1 test "bắt được tấn công" và 1 test "đường trung thực pass".

## test_crypto.py
- `sign`/`verify` đúng cặp khóa → True; sai khóa → False; sửa 1 byte data → False.
- `canonical` ổn định: cùng object (khác thứ tự key) → cùng bytes.

## test_chain.py
- Đường trung thực: mọi chữ ký valid; continuity holds; forwarder `input==output`.
- `prev_link_hash` nối đúng giữa các link liên tiếp.

## test_merkle.py
- `verify_inclusion` True cho mọi index hợp lệ.
- Sửa 1 leaf → `root()` đổi (tamper-evident).
- Cây lẻ leaf (3, 5 leaf) vẫn cho inclusion proof đúng.

## test_verifier.py (quan trọng nhất — map tới bảng threat §4.4 Design Doc / §8.1 Workflow)
| Test | Kỳ vọng |
|---|---|
| honest path | `ok=True` |
| middle sửa, ký trung thực | `reason=NODE_TAMPER`, `culprit=middle` |
| middle sửa, nói dối | `reason=TAMPER_HOP`, culprit hop `middle->backend` |
| đảo/ xóa 1 link | `reason=CHAIN_BROKEN` |
| link ký bằng khóa lạ | `reason=FORGED` |
| gửi lại nguyên request (replay) | `reason=REPLAY` |
| token attestation hết hạn / sai session | `reason=BAD_SESSION` |

## test_incident.py
- FAIL bất kỳ → có `AnomalyEvent` đã ký được append vào log; verify chữ ký event OK.

## Tiêu chí "xong"
- `pytest -q` xanh toàn bộ; mỗi dòng trong bảng threat đều có test tương ứng.
