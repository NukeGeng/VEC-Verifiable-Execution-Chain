# ĐÃ HOÀN THÀNH (VEC)

## Lõi provable (Ngày 1–8)
- [x] registry.py — Phase 0 PKI (register / register_public / public_key / is_known)
- [x] attestation.py — token + session binding (stub TEE, attest 1 lần/session)
- [x] log_service.py — append + inclusion proof + signed checkpoint
- [x] verifier.py — 6 bước, khoanh vùng node/hop (⭐ đủ 7 dòng bảng threat)
- [x] incident.py — AnomalyEvent ký + ghi log (non-repudiable)
- [x] demo.py — 5 kịch bản CLI (--scenario N chỉ mặt đúng node)
- [x] tests/ — đủ bảng threat T1–T8, pytest xanh
- [x] web/ — chain strip + Merkle log, node sửa tô đỏ khớp verdict (bind 127.0.0.1)

## Lớp AI META (Ngày 9–12) — một chiều, tư vấn, KHÔNG phải bằng chứng
- [x] vec_ai/detector.py — IsolationForest + robust z (đồng thuận, 0 false positive) + campaigns
- [x] vec_ai/synth.py — luồng sự cố: nhiễu nền + 1 chiến dịch NODE_TAMPER trên "middle"
- [x] vec_ai/explainer.py — LLM Claude + fallback template offline (suy biến mượt)
- [x] vec_ai/pipeline.py — đọc AnomalyEvent từ log THẬT → analyze (READ-ONLY)
- [x] demo_ai.py — CLI báo cáo AI (node flag đỏ + chiến dịch + báo cáo)
- [x] web AI panel — /api/ai/analyze + "AI Threat Analysis" (nhãn Advisory)
- [x] RANH GIỚI MỘT CHIỀU: vec_ai chỉ đọc; vec/ KHÔNG import vec_ai (test khẳng định)
