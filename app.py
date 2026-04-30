from flask import Flask, render_template, jsonify
import pandas as pd
import threading
from dns_monitor.paths import LOG_FILE, TEMPLATES_DIR
from dns_monitor.sniffer import start_sniffing

app = Flask(__name__, template_folder=str(TEMPLATES_DIR))


def run_sniffer():
    start_sniffing()


def load_logs():
    return pd.read_csv(LOG_FILE, names=["Time", "Domain", "Status", "IP", "Country"]).fillna("")


@app.route("/")
def index():
    try:
        data = load_logs().tail(30).values.tolist()
    except Exception:
        data = []

    return render_template("index.html", data=data)


@app.route("/data")
def chart_data():
    try:
        df = load_logs()
        counts = df.groupby("Time").size().tail(30)
        status_counts = df["Status"].value_counts()
        top_domains = df["Domain"].value_counts().head(8)
        country_counts = df[df["Country"] != ""]["Country"].value_counts().head(8)
        alert_mask = df["Status"].astype(str).str.contains("ALERT|Malicious|Suspicious", case=False, na=False)

        return jsonify({
            "time": list(counts.index),
            "count": [int(value) for value in counts.values],
            "rows": df.tail(30).values.tolist(),
            "summary": {
                "total": int(len(df)),
                "alerts": int(alert_mask.sum()),
                "normal": int((df["Status"] == "Normal").sum()),
                "unique_domains": int(df["Domain"].nunique())
            },
            "status_labels": list(status_counts.index),
            "status_values": [int(value) for value in status_counts.values],
            "top_domain_labels": list(top_domains.index),
            "top_domain_values": [int(value) for value in top_domains.values],
            "country_labels": list(country_counts.index),
            "country_values": [int(value) for value in country_counts.values]
        })
    except Exception:
        return jsonify({
            "time": [],
            "count": [],
            "rows": [],
            "summary": {
                "total": 0,
                "alerts": 0,
                "normal": 0,
                "unique_domains": 0
            },
            "status_labels": [],
            "status_values": [],
            "top_domain_labels": [],
            "top_domain_values": [],
            "country_labels": [],
            "country_values": []
        })


if __name__ == "__main__":
    thread = threading.Thread(target=run_sniffer)
    thread.daemon = True
    thread.start()

    app.run(debug=True, use_reloader=False)
