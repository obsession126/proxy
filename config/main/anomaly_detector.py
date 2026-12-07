import math

from sklearn.ensemble import IsolationForest


MIN_BASELINE_WINDOWS = 10
FEATURE_COUNT = 46


def train_isolation_forest(samples):
    if len(samples) < MIN_BASELINE_WINDOWS:
        raise ValueError(
            f"At least {MIN_BASELINE_WINDOWS} real baseline windows are required"
        )

    for sample in samples:
        if len(sample) != FEATURE_COUNT or not all(
            math.isfinite(float(value)) for value in sample
        ):
            raise ValueError("Baseline contains an invalid feature vector")

    model = IsolationForest(random_state=0)
    model.fit(samples)
    return model


def score_isolation_forest(model, vector):
    if len(vector) != FEATURE_COUNT or not all(
        math.isfinite(float(value)) for value in vector
    ):
        raise ValueError("Live profile contains an invalid feature vector")

    score = float(model.decision_function([vector])[0])
    prediction = int(model.predict([vector])[0])
    return {
        "state": "anomaly" if prediction < 0 else "normal",
        "score": score,
    }
