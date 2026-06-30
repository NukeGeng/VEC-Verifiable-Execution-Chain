# VEC — Verifiable Execution Chain

Chuỗi xác minh thực thi cho từng request: chứng minh request đi qua `client → middle → backend` **có bị node nào sửa không**, và lưu bằng chứng vào **Merkle transparency log** chống giả mạo.

> Đề tài an ninh mạng. Bản này hiện thực phần lõi khả thi (signed chain + Merkle log + chống replay + incident response); phần attestation TEE được mô phỏng bằng phần mềm; execution proof (zkVM) là future work.

## Cấu trúc
```
vec_project/
├── CLAUDE.md                 # đọc trước — hướng dẫn cho Claude Code
├── TASKS.md                  # lộ trình build theo thứ tự
├── VEC_Design_Document.md    # threat model, kiến trúc, so sánh in-toto
├── VEC_Workflow.md           # workflow Phase 0–5 + từ điển dữ liệu
├── requirements.txt
├── vec/
│   ├── crypto.py    ✅  Ed25519, SHA-256, canonical JSON
│   ├── chain.py     ✅  Link / Node / Envelope / build_chain
│   ├── merkle.py    ✅  Merkle append-only + inclusion proof
│   ├── registry.py  🟡  Phase 0 — PKI
│   ├── attestation.py 🟡 Phase 1 — TEE stub + session binding
│   ├── log_service.py 🟡 Phase 3 — log + checkpoint
│   ├── verifier.py  🟡  Phase 4 — audit 6 bước ⭐
│   └── incident.py  🟡  Phase 5 — phản hồi sự cố
├── demo.py          🟡  CLI 5 kịch bản
├── web/             🟡  giao diện trực quan hóa chuỗi + log
└── tests/           🟡  pytest theo bảng threat
```
✅ = đã chạy được · 🟡 = có spec, Claude Code điền nốt.

## Chạy
```bash
pip install -r requirements.txt
python demo.py            # 5 kịch bản trên terminal
python web/server.py      # mở http://localhost:5000
pytest -q                 # test
```

## Ý tưởng cốt lõi (1 phút)
Mỗi node ký một **Link** ghi `input_hash → output_hash` của nó. Verifier kiểm 2 điều:
- **Continuity:** `input_hash[i] == output_hash[i-1]` — bắt node *nói dối*.
- **Forwarder policy:** node proxy phải `input_hash == output_hash` — bắt node *sửa trung thực*.

Sửa kiểu nào cũng bị khoanh vùng về một node/hop cụ thể, kèm **chữ ký không thể chối**. Toàn bộ neo vào **Merkle log**: sửa log → đổi root → lộ.

## Vì sao không phải "đã có TLS rồi"
TLS bảo vệ trên dây và **kết thúc tại middle server** — middle thấy plaintext và sửa được. VEC bảo vệ toàn vẹn **xuyên qua** middle, đúng chỗ TLS bỏ trống.
# VEC-Verifiable-Execution-Chain
