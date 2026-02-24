# app.py
import os
import re
from flask import Flask, render_template, request, flash, redirect, url_for
from urllib.parse import urlparse

app = Flask(__name__)
app.secret_key = "supersecretkey"
REPORT_FOLDER = "reports"
os.makedirs(REPORT_FOLDER, exist_ok=True)

BLACKLIST = ["example-phishing.com", "malicious-site.org"]

# Analyze URL and return risk score and reason
def analyze_url(url):
    score = 0
    reasons = []
    parsed = urlparse(url)

    # 1. HTTPS check
    if parsed.scheme != "https":
        score += 20
        reasons.append("No HTTPS")

    # 2. Suspicious keywords
    keywords = ["login", "verify", "update", "secure"]
    for word in keywords:
        if word in url.lower():
            score += 10
            reasons.append(f"Contains keyword '{word}'")

    # 3. IP address in URL
    if re.match(r"https?://\d+\.\d+\.\d+\.\d+", url):
        score += 30
        reasons.append("Uses IP address instead of domain")

    # 4. Blacklist check
    domain = parsed.netloc
    if domain in BLACKLIST:
        score += 40
        reasons.append("Domain in blacklist")

    return min(score, 100), reasons

# Save report to a file
def save_report(url, score):
    report_path = os.path.join(REPORT_FOLDER, "report.txt")
    with open(report_path, "a") as f:
        f.write(f"{url},{score}\n")

# Read reports for dashboard
def load_reports():
    report_path = os.path.join(REPORT_FOLDER, "report.txt")
    reports = []
    if os.path.exists(report_path):
        with open(report_path) as f:
            for line in f:
                url, score = line.strip().split(",")
                reports.append({"url": url, "score": int(score)})
    return reports

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        url = request.form.get("url")
        if not url:
            flash("Please enter a URL")
            return redirect(request.url)
        score, reasons = analyze_url(url)
        save_report(url, score)
        flash(f"URL analyzed! Risk Score: {score}/100 | Reasons: {', '.join(reasons)}")
        return redirect(url_for("dashboard"))
    return render_template("index.html")

@app.route("/dashboard")
def dashboard():
    reports = load_reports()
    return render_template("dashboard.html", reports=reports)

if __name__ == "__main__":
    app.run(debug=True)