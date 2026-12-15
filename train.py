"""
train.py - teaches three models to recognise phishing, compares them, saves the best.

Run:  python train.py
Makes:
  model/phishing_model.joblib     the trained "brain" the website uses
  results/metrics.json            all scores
  results/model_comparison.png    chart for the results slide
  results/confusion_matrix.png    chart for the results slide
"""
import json
import time
from datetime import date
from pathlib import Path

from setup_env import ensure_env, pause_and_exit

if __name__ == "__main__":
    ensure_env(__file__)  # double-click support: install packages first, then restart in the venv

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from features import FEATURE_NAMES, extract_batch, normalize_batch, split_source

HERE = Path(__file__).parent
DATA = HERE / "data" / "Phishing_Email.csv"
MODEL_DIR = HERE / "model"
RESULTS = HERE / "results"


# ---------------------------------------------------------------------------
# 1. Load the dataset
# ---------------------------------------------------------------------------
DATA_URL = ("https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/"
            "resolve/main/Phishing_Email.csv")


def ensure_data():
    """The dataset is not stored on GitHub; download it once on a new computer."""
    if DATA.exists():
        return
    import urllib.request
    print("Downloading the email dataset (about 50 MB, only the first time)...", flush=True)
    DATA.parent.mkdir(exist_ok=True)
    part = DATA.with_suffix(".part")
    urllib.request.urlretrieve(DATA_URL, part)
    part.replace(DATA)
    print("Download finished.\n")


def load_data():
    ensure_data()
    df = pd.read_csv(DATA)
    cols = {c.lower(): c for c in df.columns}
    text_col = next(cols[c] for c in cols if "text" in c or "body" in c)
    label_col = next(cols[c] for c in cols if c in ("email type", "label", "type", "class"))
    df = df[[text_col, label_col]].rename(columns={text_col: "text", label_col: "label"})
    df = df.dropna()
    df["text"] = df["text"].astype(str)
    df = df[~df["text"].str.strip().str.lower().isin(["", "empty"])]
    df = df.drop_duplicates(subset="text")
    # emails under 5 words are mostly broken spam fragments; they taught the
    # model that any short message ("hello") is phishing
    df = df[df["text"].str.split().str.len() >= 5]
    lab =df["label"].astype(str).str.lower()
    df["y"] = np.where(lab.str.contains("phish|spam|1"), 1, 0)
    return df


def split_data(df):
    """80% to learn from, 20% kept hidden for testing. random_state=42 makes the split the
    same every time, so the website can show the exact emails the model never saw."""
    return train_test_split(df["text"].tolist(), df["y"].values, test_size=0.2,
                            stratify=df["y"], random_state=42)


# ---------------------------------------------------------------------------
# 2. The three models
# ---------------------------------------------------------------------------
def clean():
    return ("clean", FunctionTransformer(normalize_batch))


def word_tfidf():
    # single words and word pairs ("verify account")
    return TfidfVectorizer(lowercase=True, stop_words="english", ngram_range=(1, 2),
                           min_df=2, max_features=60000, sublinear_tf=True)


def char_tfidf():
    # chunks of 3-5 letters: catches p@ypal, verlfy, micros0ft
    return TfidfVectorizer(lowercase=True, analyzer="char_wb", ngram_range=(3, 5),
                           min_df=3, max_features=80000, sublinear_tf=True)


def logistic_regression():
    # newer scikit-learn renamed C to alpha (alpha = 1 / C); support both
    import inspect
    if "alpha" in inspect.signature(LogisticRegression).parameters:
        return LogisticRegression(alpha=1 / 8, max_iter=4000, class_weight="balanced")
    return LogisticRegression(C=8, max_iter=4000, class_weight="balanced")


def build_models():
    naive_bayes = Pipeline([
        clean(),
        ("words", TfidfVectorizer(lowercase=True, stop_words="english", max_features=60000)),
        ("clf", MultinomialNB()),
    ])
    logistic = Pipeline([
        clean(),
        ("feats", FeatureUnion([("words", word_tfidf()), ("chars", char_tfidf())])),
        ("clf", logistic_regression()),
    ])
    hybrid = Pipeline([
        clean(),
        ("feats", FeatureUnion([
            ("words", word_tfidf()),
            ("chars", char_tfidf()),
            ("signals", Pipeline([("extract", FunctionTransformer(extract_batch)),
                                  ("scale", StandardScaler())])),
        ])),
        ("clf", logistic_regression()),
    ])
    return {
        "Naive Bayes (words)": naive_bayes,
        "Logistic Regression (words + letters)": logistic,
        "Hybrid (words + letters + link & security signals)": hybrid,
    }


# ---------------------------------------------------------------------------
# 3. Train, test, compare
# ---------------------------------------------------------------------------
def evaluate(model, X_test, y_test):
    prob = model.predict_proba(X_test)[:, 1]
    pred = (prob >= 0.5).astype(int)
    return {
        "accuracy": accuracy_score(y_test, pred),
        "precision": precision_score(y_test, pred),
        "recall": recall_score(y_test, pred),
        "f1": f1_score(y_test, pred),
        "roc_auc": roc_auc_score(y_test, prob),
        "confusion_matrix": confusion_matrix(y_test, pred).tolist(),
    }


def save_charts(results, best_name):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed, skipping charts")
        return

    names = list(results)
    short = ["Naive Bayes", "Logistic Reg.", "Hybrid"][:len(names)]
    metrics = ["accuracy", "precision", "recall", "f1"]
    colors = ["#9aa5b1", "#5b7da8", "#1f3a5f"]
    x = np.arange(len(metrics))
    width = 0.26
    fig, ax = plt.subplots(figsize=(9, 4.8))
    for i, name in enumerate(names):
        vals = [results[name][m] * 100 for m in metrics]
        bars = ax.bar(x + (i - 1) * width, vals, width, label=short[i], color=colors[i])
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.15, f"{v:.1f}", ha="center", fontsize=8)
    lo = min(results[n][m] for n in names for m in metrics) * 100
    ax.set_ylim(max(0, lo - 4), 100.8)
    ax.set_xticks(x, ["Accuracy", "Precision", "Recall", "F1-score"])
    ax.set_ylabel("Score (%)")
    ax.set_title("Model comparison on unseen test emails")
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.09), ncol=3)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(RESULTS / "model_comparison.png", dpi=180)
    plt.close(fig)

    cm = np.array(results[best_name]["confusion_matrix"])
    fig, ax = plt.subplots(figsize=(5, 4.4))
    ax.imshow(cm, cmap="Blues")
    labels = ["Legitimate", "Phishing"]
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center", fontsize=15,
                    color="white" if cm[i, j] > cm.max() / 2 else "#1f2933")
    ax.set_xticks([0, 1], labels)
    ax.set_yticks([0, 1], labels)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title("Confusion matrix (Hybrid model)" if "Hybrid" in best_name else f"Confusion matrix ({best_name})")
    fig.tight_layout()
    fig.savefig(RESULTS / "confusion_matrix.png", dpi=180)
    plt.close(fig)


def test_samples(model):
    folder = HERE / "samples"
    if not folder.exists():
        return
    print("\nFresh test emails (not in the dataset):")
    for path in sorted(folder.iterdir()):
        raw = path.read_text(encoding="utf-8")
        body, _, _ = split_source(raw)
        p = model.predict_proba([body])[0, 1]
        print(f"  {path.name:<32} phishing probability {p * 100:5.1f}%")


def main():
    print("Loading", DATA.name)
    df = load_data()
    print(f"  {len(df):,} emails after cleaning: {df.y.sum():,} phishing, {(df.y == 0).sum():,} legitimate\n")

    X_train, X_test, y_train, y_test = split_data(df)
    print(f"Training on {len(X_train):,} emails, testing on {len(X_test):,} emails it has never seen\n")

    results, fitted = {}, {}
    for name, model in build_models().items():
        t0 = time.time()
        print(f"Training {name} ...", flush=True)
        model.fit(X_train, y_train)
        r = evaluate(model, X_test, y_test)
        r["train_seconds"] = round(time.time() - t0, 1)
        results[name], fitted[name] = r, model

    print("\n" + "-" * 92)
    print(f"{'Model':<54}{'Accuracy':>9}{'Precision':>10}{'Recall':>8}{'F1':>7}")
    print("-" * 92)
    for name, r in results.items():
        print(f"{name:<54}{r['accuracy']:>9.3f}{r['precision']:>10.3f}{r['recall']:>8.3f}{r['f1']:>7.3f}")
    print("-" * 92)

    top_name = max(results, key=lambda n: results[n]["f1"])
    hybrid_name = next(n for n in results if n.startswith("Hybrid"))
    # Keep the hybrid when it is within half a point of the top F1: a gap that small is
    # chance (which emails landed in the test set), and the hybrid also checks links.
    if results[hybrid_name]["f1"] >= results[top_name]["f1"] - 0.005:
        best_name = hybrid_name
    else:
        best_name = top_name
    best = fitted[best_name]
    cm = results[best_name]["confusion_matrix"]
    print(f"\nModel used by the website: {best_name}")
    if best_name != top_name:
        print(f"  (F1 within 0.5 points of {top_name.split(' (')[0]}; the hybrid is kept because it also checks links)")
    print(f"  Phishing caught:          {cm[1][1]:,} of {cm[1][0] + cm[1][1]:,}")
    print(f"  Phishing missed:          {cm[1][0]:,}")
    print(f"  Safe emails wrongly flagged: {cm[0][1]:,} of {cm[0][0] + cm[0][1]:,}")

    signal_weights = {}
    if "Hybrid" in best_name:
        clf = best.named_steps["clf"]
        coef = clf.coef_[0][-len(FEATURE_NAMES):]
        signal_weights = dict(sorted(zip(FEATURE_NAMES, coef.round(3).tolist()), key=lambda kv: -kv[1]))
        print("\nHow much each security signal pushes toward phishing (positive = more phishing):")
        for k, v in signal_weights.items():
            print(f"  {v:+.2f}  {k}")

    MODEL_DIR.mkdir(exist_ok=True)
    RESULTS.mkdir(exist_ok=True)
    joblib.dump({"pipeline": best, "name": best_name, "metrics": results[best_name],
                 "trained": str(date.today()), "sklearn": sklearn.__version__,
                 "train_size": len(X_train), "test_size": len(X_test)},
                MODEL_DIR / "phishing_model.joblib", compress=3)
    (RESULTS / "metrics.json").write_text(json.dumps(
        {"results": results, "best": best_name, "signal_weights": signal_weights}, indent=2))
    save_charts(results, best_name)
    print(f"\nSaved model/phishing_model.joblib and charts in results/")

    test_samples(best)

    if "feats" in best.named_steps:  # keep the GitHub Pages website (docs/) in step with the model
        print("\nUpdating the website files in docs/ ...")
        import export_web
        export_web.main()


if __name__ == "__main__":
    import sys
    try:
        main()
    except Exception as e:
        print(f"\nSomething went wrong: {e}")
        pause_and_exit(1)
    if sys.stdin and sys.stdin.isatty():  # keep a double-clicked window open to read the results
        pause_and_exit(0)
