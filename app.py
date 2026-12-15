"""
app.py - the website. Paste an email, get a verdict and the reasons.

Start it by double-clicking this file (or: python app.py).
The first time, it installs what it needs and trains the model (a few minutes).
After that it starts in a few seconds and opens your browser.
Close the black window to stop it.
"""
import socket
import sys
import threading
import webbrowser
from pathlib import Path

from setup_env import ensure_env, pause_and_exit

HERE = Path(__file__).resolve().parent

if __name__ == "__main__":
    ensure_env(__file__)  # first run: install packages; then restart inside the venv

import random  # noqa: E402

import joblib  # noqa: E402  (imported after bootstrap on purpose)
import sklearn  # noqa: E402
from flask import Flask, abort, jsonify, render_template, request  # noqa: E402

from features import URL_RE, analyze, normalize, split_source  # noqa: E402

MODEL_FILE = HERE / "model" / "phishing_model.joblib"
SAMPLES = HERE / "samples"
MIN_WORDS = 15  # below this, with no links or red flags, there is too little to judge


def load_model():
    """Load the trained model; train it first if it is missing or was made by another version."""
    if MODEL_FILE.exists():
        bundle = joblib.load(MODEL_FILE)
        if bundle.get("sklearn") == sklearn.__version__:
            return bundle
        print("The saved model was made with a different scikit-learn version. Training again...\n")
    else:
        print("No trained model yet. Training now (1-3 minutes)...\n")
    import train
    train.main()
    print()
    return joblib.load(MODEL_FILE)


bundle = load_model()
model = bundle["pipeline"]
app = Flask(__name__, template_folder=str(HERE / "templates"))


def word_reasons(text, k=8):
    """Which words in THIS email pushed the score toward phishing, and toward safe."""
    steps = model.named_steps
    clf = steps["clf"]
    if "feats" in steps:
        words = dict(steps["feats"].transformer_list)["words"]
        weights = clf.coef_[0][:len(words.vocabulary_)]
    else:
        words = steps["words"]
        weights = clf.feature_log_prob_[1] - clf.feature_log_prob_[0]
    row = words.transform(steps["clean"].transform([text])).tocsr()
    names = words.get_feature_names_out()
    contrib = [(names[i], v * weights[i]) for i, v in zip(row.indices, row.data)]
    toward_phish = [w for w, c in sorted(contrib, key=lambda x: -x[1]) if c > 0][:k]
    toward_safe = [w for w, c in sorted(contrib, key=lambda x: x[1]) if c < 0][:k]
    return toward_phish, toward_safe


def count_words(text):
    return len([w for w in URL_RE.sub(" ", text).split() if sum(ch.isalpha() for ch in w) >= 2])


def decide(prob, flags, n_words, has_links):
    high = [f for f in flags if f[1] == "high"]
    if n_words < MIN_WORDS and not has_links and not flags:
        return "unclear", (f"{n_words} word{'' if n_words == 1 else 's'} is too little to judge. "
                           f"Paste the whole email (at least {MIN_WORDS} words, or one with a link).")
    if prob >= 0.7:
        return "phishing", "The model is confident this email is phishing."
    if prob >= 0.4:
        return "suspicious", "The model is unsure. Check the red flags below before trusting it."
    if high:
        return "suspicious", ("The wording looks normal to the model, but the security checks found "
                              "high-risk signs. Do not click the links.")
    return "legitimate", "No strong signs of phishing were found."


def check(raw):
    body, header_flags, header_info = split_source(raw)
    prob = float(model.predict_proba([body])[0, 1])
    found = analyze(body)
    flags = header_flags + found["flags"]
    verdict, explanation = decide(prob, flags, count_words(body), bool(found["links"]))
    phish_words, safe_words = word_reasons(body)
    groups = {g: [f for f in flags if f[0] == g] for g in ("Sender", "Links", "Content")}
    return {
        "verdict": verdict, "explanation": explanation, "prob": round(prob * 100, 1),
        "groups": {g: v for g, v in groups.items() if v}, "links": found["links"],
        "phish_words": phish_words, "safe_words": safe_words, "header": header_info,
    }


def load_test_pool():
    """The emails the model never saw while training (same cleaning and split as train.py),
    so the Random button is a fair test. Very long and very short emails are skipped."""
    try:
        import train
        df = train.load_data()
    except Exception as e:  # dataset missing: the Random button is simply hidden
        print(f"Random email button off: {e}")
        return []
    _, X_test, _, y_test = train.split_data(df)
    pool = []
    for text, y in zip(X_test, y_test):
        text = normalize(text).strip()
        if len(text) <= 6000 and count_words(text) >= MIN_WORDS:
            pool.append((text, "phishing" if y == 1 else "legitimate"))
    print(f"Random button ready: {len(pool):,} test emails the model never saw.")
    return pool


TEST_POOL = load_test_pool()


def compare(result, truth):
    """Was the page's answer right? Phishing and Suspicious both count as 'flagged'."""
    if truth not in ("phishing", "legitimate") or result["verdict"] == "unclear":
        return None
    flagged = result["verdict"] in ("phishing", "suspicious")
    return {"truth": truth, "right": flagged == (truth == "phishing")}


def sample_names():
    return sorted(p.name for p in SAMPLES.iterdir() if p.suffix in (".txt", ".eml")) if SAMPLES.exists() else []


@app.route("/", methods=["GET", "POST"])
def home():
    email = request.form.get("email", "")
    result = check(email) if email.strip() else None
    answer = compare(result, request.form.get("truth", "")) if result else None
    return render_template("index.html", email=email, result=result, answer=answer,
                           samples=sample_names(), has_pool=bool(TEST_POOL))


@app.route("/random")
def random_email():
    if not TEST_POOL:
        abort(404)
    text, truth = random.choice(TEST_POOL)
    return jsonify({"text": text, "truth": truth})


@app.route("/sample/<name>")
def sample(name):
    if name not in sample_names():
        abort(404)
    return (SAMPLES / name).read_text(encoding="utf-8"), 200, {"Content-Type": "text/plain; charset=utf-8"}


def free_port(start):
    """Port 5000 is reserved by Windows on some laptops, so start at 8000 and skip busy ports."""
    for port in range(start, start + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise OSError("No free port found between %d and %d" % (start, start + 19))


if __name__ == "__main__":
    try:
        port = free_port(int(sys.argv[1]) if len(sys.argv) > 1 else 8000)
        url = f"http://127.0.0.1:{port}"
        print("=" * 60)
        print(f"  Phishing Email Detector is running at {url}")
        print("  Your browser will open by itself.")
        print("  Close this window to stop the detector.")
        print("=" * 60)
        threading.Timer(1.5, webbrowser.open, [url]).start()
        app.run(host="127.0.0.1", port=port, debug=False)
    except Exception as e:  # keep the window open so the error can be read
        print(f"\nSomething went wrong: {e}")
        pause_and_exit()
