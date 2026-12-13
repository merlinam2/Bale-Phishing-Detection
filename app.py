
import tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path

import joblib
import pandas as pd

from feature_extractor import extract_url_features
from domain_reputation import check_domain
from threat_intelligence import check_threat


# =====================================
# Load model
# =====================================

BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"

MODEL_PATH = MODEL_DIR / "url_only_model_v2.joblib"
FEATURE_PATH = MODEL_DIR / "url_only_feature_names_v2.joblib"

try:
    model = joblib.load(MODEL_PATH)
    FEATURE_NAMES = joblib.load(FEATURE_PATH)

except Exception as error:
    raise RuntimeError(f"Could not load model files: {error}")


# =====================================
# URL Analysis
# =====================================

def analyze_url():

    url = url_entry.get().strip()

    if not url:
        messagebox.showwarning(
            "Warning",
            "Please enter a URL."
        )
        return

    if "://" not in url:
        url = "https://" + url

    try:

        # 1. Domain reputation
        domain_result = check_domain(url)

        # 2. Threat intelligence
        threat_result = check_threat(url)

        # 3. Feature extraction
        features = extract_url_features(url)

        input_data = pd.DataFrame(
            [features],
            columns=FEATURE_NAMES
        )

        # 4. Machine learning prediction
        prediction = int(model.predict(input_data)[0])

        probabilities = model.predict_proba(input_data)[0]

        phishing_index = list(model.classes_).index(0)

        phishing_probability = (
            probabilities[phishing_index] * 100
        )

        # =================================
        # Final decision
        # =================================

        if threat_result["status"] == "malicious":

            final_status = "KNOWN MALICIOUS URL"
            final_color = "#e74c3c"

        elif domain_result["status"] == "known":

            final_status = "KNOWN DOMAIN - NOT GUARANTEED SAFE"
            final_color = "#27ae60"

        elif prediction == 0:

            final_status = "SUSPICIOUS URL - ML WARNING"
            final_color = "#e67e22"

        else:

            final_status = "UNKNOWN - EXERCISE CAUTION"
            final_color = "#f1c40f"

        # =================================
        # Display results
        # =================================

        result_label.config(
            text=final_status,
            foreground=final_color
        )

        probability_label.config(
            text=f"ML phishing probability: {phishing_probability:.2f}%"
        )

        details_label.config(
            text=(
                f"Analyzed URL:\n{url}\n\n"
                f"Domain: {domain_result['domain']}\n"
                f"Domain status: {domain_result['message']}\n\n"
                f"Threat intelligence: {threat_result['message']}"
            )
        )

    except Exception as error:

        messagebox.showerror(
            "Analysis Error",
            str(error)
        )


# =====================================
# Main Window
# =====================================

root = tk.Tk()

root.title("Bale Phishing Detection System")
root.geometry("700x500")
root.resizable(False, False)
root.configure(bg="#17202a")


# Title
title = tk.Label(
    root,
    text="AI Phishing Detection System",
    font=("Arial", 19, "bold"),
    bg="#17202a",
    fg="white"
)
title.pack(pady=(30, 10))


subtitle = tk.Label(
    root,
    text="Hybrid URL Security Analysis",
    font=("Arial", 10),
    bg="#17202a",
    fg="#bdc3c7"
)
subtitle.pack(pady=5)


# URL input
url_entry = ttk.Entry(
    root,
    font=("Arial", 12),
    width=60
)
url_entry.pack(pady=25, ipady=8)


# Analyze button
analyze_button = tk.Button(
    root,
    text="ANALYZE URL",
    command=analyze_url,
    font=("Arial", 11, "bold"),
    bg="#2980b9",
    fg="white",
    activebackground="#3498db",
    activeforeground="white",
    relief="flat",
    padx=25,
    pady=10,
    cursor="hand2"
)
analyze_button.pack(pady=5)


# Result
result_label = tk.Label(
    root,
    text="Waiting for URL analysis...",
    font=("Arial", 14, "bold"),
    bg="#17202a",
    fg="white",
    wraplength=650
)
result_label.pack(pady=(25, 8))


# ML probability
probability_label = tk.Label(
    root,
    text="",
    font=("Arial", 11),
    bg="#17202a",
    fg="#f1c40f"
)
probability_label.pack(pady=5)


# Details
details_label = tk.Label(
    root,
    text="",
    font=("Arial", 9),
    bg="#17202a",
    fg="#bdc3c7",
    wraplength=630,
    justify="center"
)
details_label.pack(pady=10)


# Disclaimer
disclaimer = tk.Label(
    root,
    text=(
        "Experimental research prototype - "
        "No result guarantees website safety."
    ),
    font=("Arial", 8),
    bg="#17202a",
    fg="#95a5a6"
)
disclaimer.pack(side="bottom", pady=15)


root.mainloop()
