🛡️ Ransomwatch – Real-Time Ransomware Behavior Detector

Here’s a polished README.md you can paste directly into GitHub:

🔐 Ransomwatch

A lightweight ransomware behavior detection system built using Python and PowerShell that monitors file system activity and detects suspicious encryption-like behavior in real time.

This project simulates how endpoint detection systems monitor file changes to identify potential ransomware attacks.

🚀 Project Overview

Ransomwatch monitors a designated directory (watch_folder) and detects:

Rapid file modifications

Bulk file renaming

Suspicious extension changes

High-frequency write operations

When suspicious activity crosses defined thresholds, alerts are generated and logged in the output directory.

🏗️ Architecture
Watched Folder
     ↓
File Activity Monitoring (Python)
     ↓
Behavior Analysis Engine
     ↓
Threshold-Based Detection
     ↓
Alert Logging
📁 Project Structure
Ransomwatch/
│
├── watch_folder/        # Monitored directory
├── output/              # Alert logs
├── config.json          # Detection thresholds
├── detector.py          # Core detection engine
├── simulator.py         # Ransomware simulation script
└── demo_run.ps1         # PowerShell automation script
🔍 Detection Logic
1️⃣ High-Frequency File Changes

If multiple files are modified within a short time window → flag suspicious behavior.

2️⃣ Rapid Extension Changes

Detects mass renaming patterns like:

file1.txt → file1.locked
file2.doc → file2.locked
3️⃣ Threshold-Based Alerting

Configured in config.json:

Max file changes per X seconds

Allowed extensions

Alert severity levels

🧪 Ransomware Simulation

The simulator.py script mimics ransomware-like behavior by:

Modifying multiple files

Renaming files with a new extension

Writing encrypted-like content

This allows safe testing inside a controlled VM environment.

⚙️ Installation & Setup
1️⃣ Clone Repository
git clone https://github.com/yourusername/ransomwatch.git
cd ransomwatch
2️⃣ Install Requirements
pip install -r requirements.txt
3️⃣ Configure Detection Rules

Edit config.json to adjust thresholds.

4️⃣ Start Detector
python detector.py
5️⃣ Run Simulation (Optional)
python simulator.py
📊 Example Alert Output
{
  "timestamp": "2026-01-21 23:14:02",
  "event": "Mass File Modification Detected",
  "files_modified": 18,
  "risk_score": 85,
  "severity": "High"
}
🎯 Key Skills Demonstrated

File system monitoring

Behavioral detection logic

Threshold tuning

Attack simulation

Blue team defensive engineering

Config-driven security rules

🔮 Future Improvements

Real-time web dashboard

Windows Event Log integration

MITRE ATT&CK mapping (T1486 – Data Encrypted for Impact)

Email or webhook alerting

Hash analysis of modified files

Entropy analysis for encryption detection

🧠 Why This Project Matters

Traditional antivirus relies on signatures.

Ransomwatch focuses on behavior detection, which is how modern EDR systems detect zero-day ransomware.

It demonstrates understanding of:

Detection engineering

Attack pattern modeling

Incident response fundamentals
