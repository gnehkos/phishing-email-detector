# Phishing Email Detection with Machine Learning

A website where you paste an email (or attach a file) and get **Phishing**, **Suspicious** or
**Legitimate**, with the reasons.

It combines three layers:
1. **A machine learning model** trained on about 14,000 labelled emails. It reads the words, word pairs and
   small letter chunks (so it also catches tricks like `p@ypal` and `verlfy`), plus 19 link and
   security signals.
2. **Security checks** a person can read: suspicious links, lookalike domains, link text that lies,
   urgent or money language, and, if the full email source is pasted, SPF / DKIM / DMARC and
   Reply-To checks.
3. **Attachment checks**: attach any file and it is inspected without being opened or run:
   the name (double extension such as `invoice.pdf.exe`, program endings, hidden characters), the
   real file type read from its first bytes (a program renamed to `.jpg` is caught), and what is
   inside (Office macros, remote templates, PDF JavaScript and auto-run actions, hidden files,
   password-protected archives, fake sign-in pages, links). This is rule-based, not machine learning,
   and it is not a virus scanner.

## Try it

**https://gnehkos.github.io/phishing-email-detector/**

Open the link, paste an email or press **Random email**, and press **Check**. Press **Attach file**
(or drop a file on the page) to check an attachment. Nothing to install.
The detector runs inside your browser, so nothing you paste or attach is sent anywhere.

---

## Run it on your own computer (optional)

Useful without internet, or to retrain the model.

1. Install **Python 3** from python.org. During setup, tick **"Add Python to PATH"**.
2. On this GitHub page click **Code > Download ZIP**, then unzip it (for example to the Desktop).
3. Double-click **`app.py`**.

A black window opens and the detector opens in your browser by itself. It is **exactly the same page**
as the website above (both show the `docs/` folder), so every update appears in both places.
Nothing needs to be installed for this. **Close the black window** to stop it.
If port 8000 is taken it uses the next free one; the black window shows the address.

To retrain, double-click **`train.py`**. The first time it installs the machine learning packages and
downloads the dataset (about 50 MB, 3-5 minutes, needs internet).

## Using the page

- **Check**: checks the email in the box.
- **Random email**: picks a random email from the dataset that the model **never saw while training**,
  checks it, and shows the real label and whether the model got it right. Click it again and again
  to test the model.
- **Attach file**: checks one or more files. Attached to an email, a dangerous file makes the whole
  email Phishing. Dropping a saved email (`.eml`) loads its source and checks its attachments too.
- **Load an example**: our own test emails and harmless demo attachments (made up, not from the dataset).
- Under 15 words with no link, the page says **Not enough text** instead of guessing. In the training
  data very short emails ("hello", "hi") are mostly spam fragments, so the model cannot judge them fairly.

---

## Folder

| File | What it does |
|---|---|
| `docs/` | The online website (GitHub Pages): `detector.js` repeats the Python prediction in JavaScript, `filecheck.js` checks attachments, `model.json` holds the trained weights |
| `check_file.py` | The attachment checker in Python. Double-click it and choose a file, or `python check_file.py file`. Same results as the website |
| `export_web.py` | Copies the trained model into `docs/` (`train.py` runs it automatically) |
| `app.py` | Opens the `docs/` website on your own computer |
| `train.py` | Trains 3 models, compares them, saves the best one and the charts |
| `features.py` | The link, content and header checks. Used by both the model and the website |
| `setup_env.py` | Lets `train.py` start with a double-click (installs packages the first time) |
| `samples/` | Test emails for the live demo; `samples/attachments/` holds harmless demo attachments |
| `model/` | The trained model |
| `results/` | Scores and charts for the slides |
| `data/` | The dataset, downloaded automatically on the first run |

## Show the training in class (optional)

Double-click `train.py`. It retrains everything (1-3 minutes) and prints a comparison table of the
3 models, how many phishing emails were caught and missed, how much each security signal matters,
and the score for every email in `samples/`.

## Results (3,498 test emails the model never saw)

| Model | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Naive Bayes (words) | 96.2% | 99.4% | 90.3% | 94.6% |
| Logistic Regression (words + letters) | 99.1% | 98.5% | 99.1% | 98.8% |
| **Hybrid (words + letters + link and security signals)** | **99.0%** | **98.3%** | **99.0%** | **98.7%** |

Logistic Regression and the Hybrid are tied; the website uses the Hybrid because it also checks links.
Charts: `results/model_comparison.png` and `results/confusion_matrix.png`.

---

## Demo order in class

1. **Results table or chart**: the models that also read letter chunks catch far more phishing than
   word-only Naive Bayes (recall 99% against 90%).
2. **Example "phishing account suspended"**: Phishing. Read out the reasons (IP-address link,
   urgency, asks for password and card).
3. **Example "phishing lookalike link"**: the text shows `paypal.com` but the link goes to
   `paypa1-...top`. Explain lookalike domains.
4. **Example "legit meeting"**: Legitimate. The model does not flag everything.
5. **Example "evasion rewrite"**: the attack link written as a normal message between classmates.
   The machine learning score drops to about 9%, so **the attacker fooled the model**. But the security
   checks still catch the IP-address link, so the verdict is Suspicious. This is defense in depth.
6. **Example "spoofed headers"**: a full email source. SPF, DKIM and DMARC all fail and replies go to
   a Gmail address. These checks come from email security protocols, not from machine learning.
7. **Random email**, a few times: real emails from the test set, with the real label shown.
8. **Attachments**: Load an example > `Invoice_2026.pdf.exe` (double extension), `scan_0042.jpg`
   (a program renamed to .jpg), `Salary_Update_2026.docm` (macros), `Payment_Details.pdf`
   (JavaScript + lookalike link), then `Course_Schedule.pdf` (no threats). Finally attach a real file
   from your own laptop with **Attach file**.

## Things to say about the limits

- The model recognises patterns; it does not understand language. Nonsense text still gets a score.
- The dataset is mostly older emails (2000s spam and mailing lists). A high test score does not prove
  it works as well on today's emails.
- Ordinary commercial emails (order and delivery notices) can look like spam to it.
- Attackers can rewrite the wording to fool the model (demo step 5).
- Machine learning is one layer. Real protection also needs SPF / DKIM / DMARC, MFA and user training.
- Future work: connect to a real inbox, a "report phishing" button that feeds new training data,
  live link blocklists, sandboxing attachments (actually running them in a safe machine), a
  transformer model such as BERT.
- The attachment checker finds known tricks, not viruses. A clean result means no trick was found,
  not that the file is guaranteed safe. It cannot see inside password-protected archives.

## If something goes wrong

- **Double-clicking `app.py` opens an editor instead of running**: right-click it > Open with > Python.
- **`python` not found / nothing happens**: reinstall Python and tick "Add Python to PATH".
- **Setup failed** (train.py): check the internet connection, then double-click `train.py` again.
- **Page looks old or the result stays empty**: press Ctrl+F5 to reload.
- **Port in use**: another copy is still running. Close its black window.
- **Never click the links in the sample emails.** They use reserved test addresses and made-up domains.
- The demo attachments are harmless: the fake `.exe` files only start with the letters `MZ` and contain
  text; the macro file holds no real macro code.

## Dataset

"Phishing Email Detection" dataset (Kaggle), downloaded from its public mirror on Hugging Face:
`zefang-liu/phishing-email-dataset`. The full dataset is not stored in this repository; only 600 emails
from its test part are included in `docs/random.json` for the Random email button.

The JavaScript version was checked against the Python model on 1,011 emails: same verdicts and
reasons on all of them, scores equal to within 0.0001 percentage points. The attachment checker
(`filecheck.js` and `check_file.py`) gives identical results on 25 test files.
