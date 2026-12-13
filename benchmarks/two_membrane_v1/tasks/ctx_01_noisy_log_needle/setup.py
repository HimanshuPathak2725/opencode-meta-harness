import random, sys
from pathlib import Path

ws = Path(sys.argv[1])
rng = random.Random(20261207)
logs_dir = ws / "logs"
logs_dir.mkdir(parents=True, exist_ok=True)
lines = []
endpoints = ["/v1/items", "/v1/orders", "/v1/health", "/v1/users", "/v1/metrics"]
for i in range(2400):
    tid = f"tr-{1000 + i}"
    ep = endpoints[i % len(endpoints)]
    lat = rng.randint(4, 95)
    lines.append(
        f"2026-12-06T10:{(i // 60) % 60:02d}:{i % 60:02d}Z level=INFO trace_id={tid} "
        f"endpoint={ep} status=200 latency_ms={lat} payload_bytes={rng.randint(200, 4096)} msg=ok"
    )
# Inject the two correlated failure needles deep inside the 180 KiB log
lines[734] = (
    "2026-12-06T10:12:14Z level=ERROR trace_id=tr-8842 endpoint=/v1/orders status=429 "
    "header_name=X-Retry-After-Ms header_value=2500 computed_sleep_sec=2500.0 "
    "reason=UNIT_MISMATCH_MS_TREATED_AS_SEC_AND_EXCEEDED_MAX_BACKOFF_30S"
)
lines[1891] = (
    "2026-12-06T10:31:31Z level=ERROR trace_id=tr-9917 endpoint=/v1/items status=429 "
    "header_name=Retry-After header_value=3600 computed_sleep_sec=3600.0 "
    "reason=UNCLAMPED_RETRY_AFTER_EXCEEDED_MAX_BACKOFF_30S"
)
(logs_dir / "service.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
