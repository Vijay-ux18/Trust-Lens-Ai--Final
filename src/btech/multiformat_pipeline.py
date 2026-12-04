"""
Multi-format training pipeline for TrustLens AI.
Generates synthetic multi-format feature samples, evaluates a Random Forest
classifier with stratified cross-validation and holdout metrics, and saves
the trained model, scaler, and metrics JSON.
"""

import json
from pathlib import Path
from typing import Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from btech.analyzers.normalization import FeatureNormalizer

BASE_DIR = Path(__file__).resolve().parent.parent.parent
MODEL_PATH = BASE_DIR / "Models" / "multiformat_model.joblib"
PREPROCESSOR_PATH = BASE_DIR / "Models" / "multiformat_preprocessor.joblib"
METRICS_PATH = BASE_DIR / "data" / "multiformat_metrics.json"


def _safe_rate(numerator: int, denominator: int) -> float:
    return float(numerator / denominator) if denominator else 0.0


def generate_synthetic_data(
    num_samples: int = 5000, seed: int = 42
) -> Tuple[pd.DataFrame, pd.Series]:
    """Generate a balanced synthetic feature dataset across benign and malicious profiles."""
    rng = np.random.default_rng(seed)
    records = []
    labels = []

    mal_profiles = [
        "macro_malware",
        "obfuscated_script",
        "masquerading_binary",
        "packed_trojan",
        "exploit_pdf",
    ]

    for _ in range(num_samples):
        label = int(rng.choice([1, 0], p=[0.5, 0.5]))
        fmt_type = str(rng.choice(["document", "binary", "script"]))
        file_size = float(rng.exponential(scale=500.0) + 1.0)

        if fmt_type == "document":
            entropy = float(rng.uniform(7.0, 7.99))
        else:
            entropy = float(rng.uniform(2.0, 5.5))

        has_executable = 0.0
        has_obfuscation = 0.0
        has_network = 0.0
        has_macros = 0.0
        is_encrypted = 0.0
        has_masquerading = 0.0
        meta_density = float(rng.uniform(0.3, 0.9))

        if label == 1:
            if fmt_type == "document":
                has_network = float(rng.choice([0.0, 1.0], p=[0.4, 0.6]))
                if rng.random() < 0.05:
                    has_macros = 1.0
                    has_executable = 1.0
            elif fmt_type == "script":
                has_macros = 1.0
                has_executable = 1.0
                has_network = float(rng.choice([0.0, 1.0], p=[0.8, 0.2]))
            elif fmt_type == "binary":
                has_network = float(rng.choice([0.0, 1.0], p=[0.9, 0.1]))
        else:
            meta_density = float(rng.uniform(0.0, 0.4))
            profile = str(rng.choice(mal_profiles))

            if profile == "macro_malware":
                fmt_type = "document"
                entropy = float(rng.uniform(7.0, 7.99))
                has_macros = 1.0
                has_executable = 1.0
                has_network = float(rng.choice([0.0, 1.0], p=[0.2, 0.8]))
                has_obfuscation = float(rng.choice([0.0, 1.0], p=[0.5, 0.5]))
            elif profile == "obfuscated_script":
                fmt_type = "script"
                entropy = float(rng.uniform(3.5, 6.5))
                has_macros = 1.0
                has_executable = 1.0
                has_obfuscation = 1.0
                has_network = float(rng.choice([0.0, 1.0], p=[0.1, 0.9]))
            elif profile == "masquerading_binary":
                fmt_type = "document"
                entropy = float(rng.uniform(7.0, 7.99))
                has_masquerading = 1.0
                has_executable = 1.0
                has_network = float(rng.choice([0.0, 1.0]))
                has_obfuscation = float(rng.choice([0.0, 1.0], p=[0.4, 0.6]))
            elif profile == "packed_trojan":
                fmt_type = "binary"
                entropy = float(rng.uniform(7.2, 8.0))
                has_executable = 1.0
                is_encrypted = 1.0
                has_obfuscation = 1.0
                has_network = float(rng.choice([0.0, 1.0]))
            elif profile == "exploit_pdf":
                fmt_type = "document"
                entropy = float(rng.uniform(7.0, 7.99))
                has_macros = 1.0
                has_executable = 1.0
                has_network = 1.0
                has_obfuscation = float(rng.choice([0.0, 1.0], p=[0.6, 0.4]))

        susp_count = (
            has_executable
            + has_obfuscation
            + has_network
            + has_macros
            + is_encrypted
            + (2.0 * has_masquerading)
        )

        records.append(
            {
                "file_size_kb": file_size,
                "entropy": entropy,
                "has_executable_code": has_executable,
                "has_obfuscation": has_obfuscation,
                "has_network_indicators": has_network,
                "has_macros_or_scripts": has_macros,
                "is_encrypted_or_packed": is_encrypted,
                "has_masquerading": has_masquerading,
                "metadata_density": meta_density,
                "suspicious_indicators_count": susp_count,
            }
        )
        labels.append(label)

    feature_cols = FeatureNormalizer.get_feature_list()
    df_X = pd.DataFrame(records)[feature_cols]
    ser_y = pd.Series(labels, name="label")
    return df_X, ser_y


def train_multiformat_pipeline(num_samples: int = 10000) -> None:
    """Train the multi-format Random Forest model, save artifacts, and write metrics."""
    print("Generating training dataset for multi-format pipeline...")
    X, y = generate_synthetic_data(num_samples=num_samples, seed=42)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=y
    )

    rf = RandomForestClassifier(
        n_estimators=100,
        max_depth=6,
        min_samples_leaf=5,
        class_weight="balanced",
        random_state=42,
    )

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_pipe = Pipeline([("scaler", StandardScaler()), ("rf", rf)])
    print("Evaluating Random Forest via Stratified 5-Fold CV...")
    cv_scores = cross_validate(
        cv_pipe,
        X_train,
        y_train,
        cv=cv,
        scoring=["accuracy", "precision", "recall", "f1"],
    )

    print(f"CV Mean Accuracy:  {cv_scores['test_accuracy'].mean() * 100:.2f}%")
    print(f"CV Mean Precision: {cv_scores['test_precision'].mean() * 100:.2f}%")
    print(f"CV Mean Recall:    {cv_scores['test_recall'].mean() * 100:.2f}%")
    print(f"CV Mean F1-Score:  {cv_scores['test_f1'].mean() * 100:.2f}%")

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=6,
        min_samples_leaf=5,
        class_weight="balanced",
        random_state=42,
    )
    model.fit(X_train_scaled, y_train)

    y_pred = model.predict(X_test_scaled)
    acc = float(accuracy_score(y_test, y_pred))
    tn, fp, fn, tp = [int(v) for v in confusion_matrix(y_test, y_pred).ravel()]

    tpr = _safe_rate(tp, tp + fn)
    tnr = _safe_rate(tn, tn + fp)
    fpr = _safe_rate(fp, fp + tn)
    fnr = _safe_rate(fn, fn + tp)

    print("\nHoldout Evaluation:")
    print(f"Test Accuracy: {acc * 100:.2f}%")
    print(f"TPR: {tpr * 100:.2f}% | TNR: {tnr * 100:.2f}%")
    print(f"FPR: {fpr * 100:.2f}% | FNR: {fnr * 100:.2f}%")

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    PREPROCESSOR_PATH.parent.mkdir(parents=True, exist_ok=True)
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, PREPROCESSOR_PATH)
    print(f"Saved model to {MODEL_PATH} and scaler to {PREPROCESSOR_PATH}")

    report = classification_report(y_test, y_pred, output_dict=True)
    metrics = {
        "accuracy": acc,
        "cv_accuracy_mean": float(cv_scores["test_accuracy"].mean()),
        "cv_precision_mean": float(cv_scores["test_precision"].mean()),
        "cv_recall_mean": float(cv_scores["test_recall"].mean()),
        "cv_f1_mean": float(cv_scores["test_f1"].mean()),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "tpr": tpr,
        "tnr": tnr,
        "fpr": fpr,
        "fnr": fnr,
        "classification_report": report,
        "feature_importances": dict(zip(X.columns, model.feature_importances_.tolist())),
    }

    with METRICS_PATH.open("w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=4)
    print(f"Saved metrics to {METRICS_PATH}")


if __name__ == "__main__":
    train_multiformat_pipeline()