# app.py
from flask import Flask, render_template, request, jsonify
import pickle
import numpy as np
from extract_features import extract_url_features
from extract_features import extract_url_features, count_suspicious_words, has_many_subdomains

app = Flask(__name__)

# Load trained ML model
model = pickle.load(open("model.pkl", "rb"))

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/predict", methods=["POST"])


def predict():
    try:
        url = request.form.get("url", "").strip()

        if not url:
            return render_template(
                "index.html",
                prediction="ERROR",
                message="No URL provided.",
                color="danger"
            )

        # ==============================
        # 1️⃣ RULE-BASED OVERRIDE (FIRST)
        # ==============================
        suspicious_count = count_suspicious_words(url)
        subdomain_flag = has_many_subdomains(url)

        # 🚨 IP-based URL check
        import re
        if re.search(r'\b\d{1,3}(\.\d{1,3}){3}\b', url):
            pred = 0

        # 🚨 URL shortener check
        elif any(short in url.lower() for short in [
            "bit.ly","tinyurl","goo.gl","ow.ly","t.co","is.gd","buff.ly"
        ]):
            pred = 0

        # 🚨 Keyword + subdomain rule
        elif suspicious_count >= 2 or subdomain_flag == 1:
            pred = 0

        else:
            # ==============================
            # 2️⃣ ML-BASED PREDICTION
            # ==============================
            features = extract_url_features(url)

            features = [-f if f != 0 else 0 for f in features]

            expected = getattr(model, "n_features_in_", None)
            if expected is not None:
                if len(features) < expected:
                    features += [-1] * (expected - len(features))
                elif len(features) > expected:
                    features = features[:expected]

            X = np.array(features, dtype=float).reshape(1, -1)
            pred = model.predict(X)[0]

        # ==============================
        # 3️⃣ FINAL OUTPUT
        # ==============================
        if int(pred) == 1:
            label = "SAFE LINK ✔"
            msg = "This URL appears to be safe."
            color = "safe"
        else:
            label = "DANGEROUS LINK ⚠"
            msg = "This link looks fraudulent or harmful. Avoid clicking!"
            color = "danger"

        # Debug (optional)
        print("\n===== DEBUG =====")
        print("URL:", url)
        print("Suspicious count:", suspicious_count)
        print("Subdomain flag:", subdomain_flag)
        print("Prediction:", pred)
        print("===============\n")

        return render_template(
            "index.html",
            prediction=label,
            message=msg,
            color=color
        )

    except Exception as e:
        print("Prediction Error:", e)
        return render_template(
            "index.html",
            prediction="ERROR",
            message=str(e),
            color="danger"
        )

# Optional debug API
@app.route("/debug")
def debug_url():
    url = request.args.get("url", "").strip()
    if not url:
        return jsonify({"error": "Provide ?url= parameter"}), 400

    features = extract_url_features(url)
    X = np.array(features, dtype=float).reshape(1, -1)
    
    # Rule-based override for strong phishing signals
    suspicious_count = count_suspicious_words(url)
    has_subdomains = has_many_subdomains(url)

    if suspicious_count >= 2 or has_subdomains == 1:
        pred = 0   # FRAUD
    else:
        pred = model.predict(X)[0]


    return jsonify({
        "url": url,
        "features": features,
        "prediction": int(pred),
        "meaning": "SAFE" if int(pred) == 1 else "DANGEROUS"
    })

if __name__ == "__main__":
    app.run(debug=True)
