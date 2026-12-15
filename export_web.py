"""
export_web.py - copies the trained model into docs/ so the website runs in the browser
(GitHub Pages cannot run Python, so the browser does the prediction in JavaScript).

Run after train.py (train.py also runs it automatically). Makes:
  docs/model.json     word / letter-chunk weights, signal weights, settings
  docs/samples.json   the demo emails from samples/
  docs/random.json    emails from the test set the model never saw, for the Random button
"""
import json
import random
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS

from features import FEATURE_NAMES, URL_RE, normalize

HERE = Path(__file__).parent
DOCS = HERE / "docs"
RANDOM_COUNT = 600   # how many unseen test emails the Random button can pick from
MIN_WORDS = 15


def r(x, digits=6):
    return float(f"{x:.{digits}g}")


def vectorizer_block(vec, coef):
    terms = vec.get_feature_names_out().tolist()
    return {"terms": terms, "idf": [r(v) for v in vec.idf_], "coef": [r(v) for v in coef]}


def count_words(text):
    return len([w for w in URL_RE.sub(" ", text).split() if sum(ch.isalpha() for ch in w) >= 2])


def export_model():
    bundle = joblib.load(HERE / "model" / "phishing_model.joblib")
    pipe = bundle["pipeline"]
    if "feats" not in pipe.named_steps:
        raise SystemExit("export_web.py needs the Logistic Regression or Hybrid model")
    union = dict(pipe.named_steps["feats"].transformer_list)
    clf = pipe.named_steps["clf"]
    coef = clf.coef_[0]
    words, chars = union["words"], union["chars"]
    nw, nc = len(words.vocabulary_), len(chars.vocabulary_)
    model = {
        "name": bundle["name"],
        "trained": bundle["trained"],
        "metrics": {k: r(v, 4) for k, v in bundle["metrics"].items() if isinstance(v, float)},
        "intercept": r(clf.intercept_[0], 8),
        "stop_words": sorted(ENGLISH_STOP_WORDS),
        "word": {**vectorizer_block(words, coef[:nw]), "ngram": list(words.ngram_range),
                 "sublinear": bool(words.sublinear_tf)},
        "char": {**vectorizer_block(chars, coef[nw:nw + nc]), "ngram": list(chars.ngram_range),
                 "sublinear": bool(chars.sublinear_tf)},
        "signals": None,
    }
    if "signals" in union:
        scaler = union["signals"].named_steps["scale"]
        model["signals"] = {"names": FEATURE_NAMES, "mean": [r(v, 8) for v in scaler.mean_],
                            "scale": [r(v, 8) for v in scaler.scale_],
                            "coef": [r(v) for v in coef[nw + nc:]]}
    return model


def export_random():
    import train
    df = train.load_data()
    _, X_test, _, y_test = train.split_data(df)
    pool = []
    for text, y in zip(X_test, y_test):
        text = normalize(text).strip()
        if len(text) <= 6000 and count_words(text) >= MIN_WORDS:
            pool.append([text, "phishing" if y == 1 else "legitimate"])
    random.Random(7).shuffle(pool)
    return pool[:RANDOM_COUNT]


def main():
    DOCS.mkdir(exist_ok=True)
    model = export_model()
    (DOCS / "model.json").write_text(json.dumps(model, separators=(",", ":")), encoding="utf-8")
    samples = {p.name: p.read_text(encoding="utf-8")
               for p in sorted((HERE / "samples").iterdir()) if p.suffix in (".txt", ".eml")}
    (DOCS / "samples.json").write_text(json.dumps(samples, ensure_ascii=False), encoding="utf-8")
    pool = export_random()
    (DOCS / "random.json").write_text(json.dumps(pool, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    for name in ("model.json", "samples.json", "random.json"):
        print(f"  docs/{name:<13} {(DOCS / name).stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
