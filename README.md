# 🔍 Log Analyzer (Cybersecurity Portfolio Project)

## 📌 Overview
This project is a **Python-based log analyzer** that scans login events to detect suspicious activity.
It identifies:
- 🚨 **Brute-force attempts** — many failed logins from the same IP.  
- 🚨 **Targeted usernames** — repeated failures against the same user account.  
- ⚠️ **Suspicious successes** — accounts that succeed shortly after multiple failures (possible compromise).  

---

## 🎢 Purpose & Reasoning
- **Purpose**: To simulate how defenders detect unauthorized login attempts in real-world systems.  
- **Reasoning**: Authentication logs are one of the first places security teams check when investigating breaches. This project applies Python to replicate that process.  
- **Benefits**:
  - Demonstrates cybersecurity thinking and monitoring skills.  
  - Shows ability to parse, analyze, and summarize log data.  
  - Provides a strong starting point for future SIEM-like tools.  

---

## ⚙️ How It Works
1. Reads a log file (`sample_logs.txt`).  
2. Uses regex to parse each entry (timestamp, IP, user, result).  
3. Tracks failed attempts within a time window.  
4. Flags suspicious IPs, usernames, and successes.  
5. Outputs a clean summary report to the console.  

---

## 💻 Example Usage
Run the analyzer from the terminal:
```bash
python analyzer.py
```

Optional arguments:
```bash
python analyzer.py sample_logs.txt --threshold 4 --window 120
```
- `--threshold` → Number of fails before flagging (default: 4)  
- `--window` → Time window in seconds (default: 120)

---

## 📊 Example Output
```
=== SUMMARY ===
File: sample_logs.txt
Failed login threshold: 4 in 120s window

🚨 Suspected brute-force by IP:
  - 203.0.113.77 (total fails: 4)

🚨 Suspected targeted usernames:
  - guest (total fails: 4)

⚠️ Success after multiple rapid failures (possible compromise):
  - 2025-09-14 09:06:40 user=root ip=192.168.1.33 (recent fails: 3)
  - 2025-09-14 09:10:45 user=guest ip=192.168.1.50 (recent fails: 4)

=== Counters ===
Failed logins by IP:
  203.0.113.77: 4
  192.168.1.33: 3

Failed logins by user:
  guest: 4
  root: 3
```

---

## 🖼️ Screenshot (optional)
If you add `screenshot.png` to this folder, this will render it in the README:
```markdown
![Example Output](screenshot.png)
```

---

## 🕎 Future Enhancements
- Export results to CSV/JSON for reporting.  
- Add color-coded output for better visibility.  
- Adapt parser for real system logs (Linux auth logs, Windows Security logs).  
- Build a simple web dashboard with Streamlit.  

---

## 🌀 Cybersecurity Relevance
Authentication security is the **first line of defense**.  
This project demonstrates practical skills in:
- Log monitoring
- Threat detection
- Python scripting for cybersecurity
