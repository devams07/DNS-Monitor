# 🛡️ DNS Traffic Monitoring & Analysis System

🚀 A cybersecurity-focused project that captures, analyzes, and visualizes DNS traffic in real-time to detect suspicious and malicious domain activity.

---

## 📌 Overview

This project monitors network traffic using packet sniffing techniques and extracts DNS queries to analyze domain behavior. It helps in identifying:

* Malicious domains
* Suspicious patterns (random or long domains)
* DNS over HTTPS (DoH) activity
* Normal browsing behavior

---

## 🎯 Features

* 🔍 Real-time DNS packet capture using **Scapy**
* 🌐 Domain extraction from network traffic
* 🧠 Rule-based detection system
* 🚨 Detection of:

  * Blacklisted domains
  * Suspicious keywords
  * DNS tunneling patterns
  * DoH (Encrypted DNS)
* 📊 Live dashboard using **Flask**
* 📈 Graph visualization using **Chart.js**
* 📝 Logging system (CSV-based)

---

## 🧰 Tech Stack

* **Python**
* **Scapy** (Packet Sniffing)
* **Flask** (Web Framework)
* **Pandas** (Data Handling)
* **Chart.js** (Visualization)

---

## 📂 Project Structure

```
DNS Traffic Monitoring & Analysis/
│
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── data/
│   ├── logs.csv
│   ├── malicious_domain.txt
│   ├── suspicious_keywords.txt
│   └── whitelist.txt
│
│
├── dns_monitor/
│   ├── templates/
│   └── index.html
│   ├── __init__.py
│   ├── analyzer.py
│   ├── paths.py
│   ├── sniffer.py
│   └── __pycache__/
```

---

## 🧠 Detection Logic

The system uses rule-based detection with custom wordlists:

### 🔹 1. Wordlist-Based Detection

* **malicious_domain.txt** → Known malicious domains
* **suspicious_keywords.txt** → Keywords like `login`, `verify`, `secure`, `bank`, etc.
* **whitelist.txt** → Trusted domains (Google, Microsoft, GitHub, etc.)

---

### 🔹 2. Rule-Based Detection

* Long domains → Possible DNS tunneling
* Random-looking domains → Suspicious behavior
* Keyword matching → Phishing indicators
* DoH provider detection → Encrypted DNS usage

---

## ⚙️ Installation

```bash
git clone https://github.com/devams07/DNS-Monitor.git
cd DNS-Monitor
pip install -r requirements.txt
```

---

## ▶️ Usage

```bash
python app.py
```

Then open:

```
http://127.0.0.1:5000
```

---

## ⚠️ Important Notes

* Run as **Administrator** (required for packet capture)
* Install **Npcap** with WinPcap compatibility mode
* Disable **Secure DNS (DoH)** in browser for full visibility
* Use only in **authorized and ethical environments**

---

## 📊 Output

* Live DNS traffic table
* Suspicious & malicious domain alerts
* Real-time graph of DNS requests

---

## 🚀 Future Enhancements

* 🌍 IP → Geolocation tracking
* 📡 Advanced DNS tunneling detection
* 📊 Real-time dashboard (auto-refresh)
* 🚨 Alert notification system
* 📁 Export logs as report

---

## 👨‍💻 Author

**Deva M S**

---

## 📜 License

This project is for **educational and ethical cybersecurity purposes only**.
