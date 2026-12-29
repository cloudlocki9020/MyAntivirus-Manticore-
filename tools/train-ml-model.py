#!/usr/bin/env python3
"""آموزش مدل خطی (رگرسیون لجستیک) برای طبقه‌بند PE.

ورودی: مجموعهٔ برچسب‌دار `tools/ml-dataset.csv` — هر سطر یک نمونه با ویژگی‌های
عددی همان ترتیب `HeuristicClassifier.FeatureNames` و ستون `label` (1 = بدخیم).

خروجی: `data/ml-model.json` با وزن‌ها، بایاس، آستانه و معیارهای ارزیابی.

اجرا:
    python tools/train-ml-model.py [dataset.csv] [out.json]
"""
import csv
import json
import math
import sys
from pathlib import Path

FEATURES = [
    "is_pe", "max_section_entropy", "writable_executable", "entry_outside_sections",
    "no_import_table", "suspicious_import_sets", "unsigned", "packer_section_name",
    "tls_callbacks", "large_overlay", "section_count", "unsigned_suspicious_imports",
]


def load(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            x = [float(str(row[name]).strip().lower() in ("true", "1")) if str(row[name]).strip().lower() in ("true", "false")
                 else float(row[name]) for name in FEATURES]
            y = 1 if row["label"].strip() == "1" else 0
            rows.append((x, y))
    return rows


def train(rows, epochs=4000, lr=0.35):
    n = len(FEATURES)
    w = [0.0] * n
    b = 0.0
    for _ in range(epochs):
        gw = [0.0] * n
        gb = 0.0
        for x, y in rows:
            z = b + sum(w[i] * x[i] for i in range(n))
            p = 1.0 / (1.0 + math.exp(-z))
            err = p - y
            for i in range(n):
                gw[i] += err * x[i]
            gb += err
        m = len(rows)
        for i in range(n):
            w[i] -= lr * gw[i] / m
        b -= lr * gb / m
    return w, b


def evaluate(rows, w, b, threshold=0.5):
    tp = tn = fp = fn = 0
    for x, y in rows:
        z = b + sum(w[i] * x[i] for i in range(len(w)))
        p = 1.0 / (1.0 + math.exp(-z))
        pred = 1 if p >= threshold else 0
        if y == 1 and pred == 1:
            tp += 1
        elif y == 0 and pred == 0:
            tn += 1
        elif y == 0 and pred == 1:
            fp += 1
        else:
            fn += 1
    total = tp + tn + fp + fn
    acc = (tp + tn) / total if total else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    return acc, tpr, fpr, tp, tn, fp, fn


def main():
    root = Path(__file__).resolve().parent.parent
    dataset = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "tools" / "ml-dataset.csv"
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "data" / "ml-model.json"

    rows = load(dataset)
    if not rows:
        print("dataset is empty")
        return 1

    w, b = train(rows)
    acc, tpr, fpr, tp, tn, fp, fn = evaluate(rows, w, b)
    model = {
        "version": "1",
        "feature_names": FEATURES,
        "weights": [round(v, 6) for v in w],
        "bias": round(b, 6),
        "threshold": 0.5,
        "accuracy": round(acc, 4),
        "true_positive_rate": round(tpr, 4),
        "false_positive_rate": round(fpr, 4),
        "training_samples": len(rows),
        "confusion": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "trained_by": "tools/train-ml-model.py",
    }
    out.write_text(json.dumps(model, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"samples={len(rows)} accuracy={acc:.3f} tpr={tpr:.3f} fpr={fpr:.3f} -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
