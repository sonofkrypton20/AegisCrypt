from ml_model import detect_anomalies

tests = [
    {"failed_attempts": 0,  "hour": 10},
    {"failed_attempts": 1,  "hour": 14},
    {"failed_attempts": 20, "hour": 3},
    {"failed_attempts": 50, "hour": 2},
    {"failed_attempts": 30, "hour": 1},
]

results = detect_anomalies(tests)
for t, (log, score, label) in zip(tests, results):
    print(f"  attempts={t['failed_attempts']:2d}  hour={t['hour']:2d}  ->  score={score:+.4f}  [{label}]")
