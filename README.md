# PII Masking for Logs — Detect and Redact Before You Share

Zero-dependency Python tool that scans log / CSV / JSON files for personal
data, writes a masked copy, and produces a summary report that never
contains the original values.

Detected: email, Korean and international phone numbers, credit cards
(Luhn-validated), Korean resident registration numbers (checksum-validated,
detection only), Korean business registration numbers (checksum-validated),
IPv4/IPv6, API keys (`sk-`, `AKIA`, `ghp_`, Slack, Google), bearer tokens,
JWTs, and passport numbers (keyword-gated to suppress false positives).

Checksum and context validation keep false positives low: a random
13-digit order ID or an invalid card number is not flagged.

## Usage

```bash
python3 pii_mask.py app.log --out-dir masked/ --report report.md
python3 pii_mask.py app.log --no-mask --fail-on-findings   # CI gate
python3 pii_mask.py data.csv export.json --json
```

Masked values become `[REDACTED:TYPE]` placeholders. Files are processed
line by line (streaming), so large logs are fine.

Pair it with an LLM cost report: mask prompt bodies first, then share the
usage log for cost analysis without leaking customer data.

**[Get the PII Masking Audit Report on Gumroad ($25)](https://fwanyo.gumroad.com/l/jbjegm)**

---

## 한국어 안내

로그·CSV·JSON 파일에서 개인정보 패턴을 탐지해 마스킹된 사본과, 원본 값을
포함하지 않는 요약 리포트를 만드는 의존성 없는 Python 도구입니다.
신용카드(Luhn), 주민등록번호·사업자등록번호(체크섬) 검증을 거쳐 오탐을
줄입니다. 주민등록번호는 탐지만 하며 생성하지 않습니다.
