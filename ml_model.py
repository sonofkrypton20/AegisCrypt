"""
ml_model.py -- Isolation Forest anomaly detector for IDS
---------------------------------------------------------
Training data simulates normal user behaviour:
  - failed_attempts : 0-2   (low failure rate)
  - login_time_hour : 8-22  (business / evening hours)

Detection uses a HYBRID approach:
  1. IsolationForest ML model (primary)
  2. Explicit threshold rules (safety net for extreme cases)

Prediction mapping:
   Low Risk  -- normal, inlier, score above threshold
   High Risk -- outlier: ML-flagged OR rule-triggered
"""

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

np.random.seed(42)

# ---- Training Data ----------------------------------------
# 500 normal samples + 50 anomaly samples so the model
# learns a meaningful decision boundary (contamination=0.1)
N_NORMAL  = 500
N_ANOMALY = 50   # 10% -- matches contamination param

# Normal traffic: low failures, business hours
normal_attempts   = np.random.randint(0, 3,  size=N_NORMAL)
normal_hours      = np.random.randint(8, 23, size=N_NORMAL)

# Anomalous traffic: many failures, odd hours
anom_attempts     = np.random.randint(10, 50, size=N_ANOMALY)
anom_hours        = np.concatenate([
    np.random.randint(0, 6,  size=N_ANOMALY // 2),
    np.random.randint(23, 24, size=N_ANOMALY // 2),
])

all_attempts = np.concatenate([normal_attempts, anom_attempts])
all_hours    = np.concatenate([normal_hours,    anom_hours])
TRAINING_DATA = np.column_stack([all_attempts, all_hours])

# ---- Train Model ------------------------------------------
scaler = StandardScaler()
model  = IsolationForest(
    n_estimators=300,
    contamination=0.1,      # ~10% of training set are anomalies
    max_samples='auto',
    random_state=42,
)

scaler.fit(TRAINING_DATA)
model.fit(scaler.transform(TRAINING_DATA))

# Derive decision threshold from the model's internal scorer
SCORE_THRESHOLD = model.offset_          # negative value set by contamination

try:
    print(f"[ML] IsolationForest trained  (normal={N_NORMAL}, anomaly={N_ANOMALY})")
    print(f"[ML] Decision threshold: {SCORE_THRESHOLD:.4f}")
    print(f"[ML] Rule thresholds  : attempts > 5  OR  hour < 6  OR  hour > 22")
except (UnicodeEncodeError, OSError):
    pass


# ---- Feature Extraction -----------------------------------
def log_to_features(log):
    failed = int(log.get("failed_attempts", 0))
    hour   = int(log.get("hour", 12))
    return [failed, hour]


# ---- Hybrid Scoring Logic --------------------------------
def calculate_hybrid_score(log, ml_prediction):
    """
    Combines rule-based and ML-based scoring.
    - Rule: failed_attempts >= 5  (+50)
    - Rule: hour < 6 or hour > 22 (+30)
    - ML:   anomaly prediction (-1) (+40)
    """
    score = 0
    failed = int(log.get("failed_attempts", 0))
    hour   = int(log.get("hour", 12))

    if failed >= 5:
        score += 50
    
    if hour < 6 or hour > 22:
        score += 30
    
    if ml_prediction == -1:
        score += 40
    
    return score

def get_risk_level(score, is_blocked=False):
    """
    Maps score to risk labels.
    - 0 to 30  -> Safe
    - 31 to 70 -> Suspicious
    - 71+      -> Critical
    """
    if is_blocked:
        return "Blocked"
    if score > 70:
        return "Critical"
    if score > 30:
        return "Suspicious"
    return "Safe"


# ---- Main Detection Entry Point ---------------------------
def detect_anomalies(logs):
    """
    Score a list of log dicts.
    Returns: list of (log, hybrid_score, label) tuples.
    """
    if not logs:
        return []

    features    = np.array([log_to_features(l) for l in logs])
    scaled      = scaler.transform(features)
    predictions = model.predict(scaled) # 1=normal, -1=anomaly

    results = []
    for log, pred in zip(logs, predictions):
        score = calculate_hybrid_score(log, int(pred))
        label = get_risk_level(score)
        results.append((log, score, label))

    return results
