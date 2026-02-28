import os
import json
import time
from datetime import datetime, timezone
from collections import deque, Counter

# -----------------------------
# Helper functions
# -----------------------------

def now_utc_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config(path="config.json"):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def ensure_dirs(output_path):
    os.makedirs(output_path, exist_ok=True)


def write_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def write_md(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def snapshot_files(root):
    """
    Returns:
      dict { full_path: { "mtime": float, "size": int } }
    """
    file_map = {}
    for base, _, files in os.walk(root):
        for name in files:
            fp = os.path.join(base, name)
            try:
                st = os.stat(fp)
                file_map[fp] = {"mtime": st.st_mtime, "size": st.st_size}
            except FileNotFoundError:
                # file may disappear mid-scan
                continue
    return file_map


def ext_of(filename):
    return os.path.splitext(filename)[1].lower()


def filename_only(path):
    return os.path.basename(path)


def print_live_summary(summary, thresholds):
    c = summary["counts"]
    print(
        f"[LIVE] RENAMED={c.get('RENAMED',0)}/{thresholds['rename_events']} | "
        f"MODIFIED={c.get('MODIFIED',0)}/{thresholds['modified_events']} | "
        f"CREATED={c.get('CREATED',0)} | "
        f"SuspExt={summary['suspicious_ext_unique_count']}/{thresholds['new_extensions_count']} | "
        f"RansomNote={summary['ransom_note_hits']}/{thresholds['ransom_note_hits']}"
    )


# -----------------------------
# Ransomware Detector
# -----------------------------

class RansomwareDetector:
    def __init__(self, config):
        self.watch_path = config["watch_path"]
        self.output_path = config["output_path"]

        self.time_window = config["time_window_seconds"]
        self.thresholds = config["thresholds"]

        self.suspicious_exts = set([e.lower() for e in config["suspicious_extensions"]])
        self.ransom_notes = set([n.lower() for n in config["ransom_note_filenames"]])

        # Rolling event buffer: (timestamp, event_type, file_path)
        self.events = deque()

        # For rename detection (best-effort heuristic)
        self.prev_snapshot = snapshot_files(self.watch_path)

        # Trigger + cooldown state
        self.incident_triggered = False
        self.cooldown_seconds = 15
        self.last_incident_time = None

    def add_event(self, event_type, file_path):
        ts = time.time()
        self.events.append((ts, event_type, file_path))
        self.cleanup_old_events()

    def cleanup_old_events(self):
        cutoff = time.time() - self.time_window
        while self.events and self.events[0][0] < cutoff:
            self.events.popleft()

    def summarize_events(self):
        counts = Counter([e[1] for e in self.events])

        # Count new suspicious extensions in window
        exts = []
        ransom_note_hits = 0

        for _, _, fp in self.events:
            name = filename_only(fp).lower()
            if name in self.ransom_notes:
                ransom_note_hits += 1
            exts.append(ext_of(fp))

        ext_counts = Counter(exts)
        suspicious_ext_seen = len([e for e in ext_counts if e in self.suspicious_exts])

        # keep last 10 file events for evidence display
        sample_files = []
        for _, _, fp in list(self.events)[-10:]:
            sample_files.append(fp)

        return {
            "counts": dict(counts),
            "suspicious_ext_unique_count": suspicious_ext_seen,
            "ransom_note_hits": ransom_note_hits,
            "sample_files": sample_files
        }

    def check_trigger(self):
        summary = self.summarize_events()

        rename_events = summary["counts"].get("RENAMED", 0)
        modified_events = summary["counts"].get("MODIFIED", 0)
        new_exts = summary["suspicious_ext_unique_count"]
        ransom_hits = summary["ransom_note_hits"]

        reasons = []

        if rename_events >= self.thresholds["rename_events"]:
            reasons.append("Rename spike detected")

        if modified_events >= self.thresholds["modified_events"]:
            reasons.append("Mass modification spike detected")

        if new_exts >= self.thresholds["new_extensions_count"]:
            reasons.append("Suspicious extension burst detected")

        if ransom_hits >= self.thresholds["ransom_note_hits"]:
            reasons.append("Ransom note dropped")

        hit = len(reasons) > 0
        return hit, summary, reasons

    def generate_incident(self, summary, reasons):
        incident_id = f"RW-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
        ts = now_utc_iso()

        incident = {
            "incident_id": incident_id,
            "title": "Possible Ransomware Activity",
            "severity": "CRITICAL",
            "priority": "P1",
            "trigger_reasons": reasons,
            "timestamp_utc": ts,
            "watch_path": os.path.abspath(self.watch_path),
            "time_window_seconds": self.time_window,
            "evidence": summary,
            "recommended_actions": [
                "Isolate the affected host from the network immediately.",
                "Stop suspicious processes (if identified) and preserve memory if possible.",
                "Collect forensic artifacts: file samples, process tree, logs.",
                "Check for ransom note + extension patterns across endpoints.",
                "Escalate to IR team and begin containment workflow."
            ]
        }

        ensure_dirs(self.output_path)

        json_path = os.path.join(self.output_path, f"{incident_id}.json")
        md_path = os.path.join(self.output_path, f"{incident_id}.md")

        write_json(json_path, incident)

        md = f"""# 🚨 Incident Report — Possible Ransomware Activity

**Incident ID:** {incident_id}  
**Severity:** CRITICAL (P1)  
**Time (UTC):** {ts}  
**Monitored Folder:** `{incident["watch_path"]}`  
**Detection Window:** {self.time_window}s  

---

## ✅ Evidence Summary

- **Rename events (window):** {summary["counts"].get("RENAMED", 0)}
- **Modified events (window):** {summary["counts"].get("MODIFIED", 0)}
- **Created events (window):** {summary["counts"].get("CREATED", 0)}
- **Deleted events (window):** {summary["counts"].get("DELETED", 0)}
- **Unique suspicious extensions detected:** {summary["suspicious_ext_unique_count"]}
- **Ransom note hits:** {summary["ransom_note_hits"]}

---

## 🎯 Trigger Reasons

- """ + "\n- ".join(reasons) + """

---

## 🧾 Evidence Samples (Last 10 file events)

""" + "\n".join([f"- `{p}`" for p in summary.get("sample_files", [])]) + """

---

## 🛡️ Recommended Actions (SOC)

1. Isolate host from network immediately
2. Identify and stop suspicious processes
3. Preserve logs + collect forensic artifacts
4. Hunt for extension/ransom note indicators on other machines
5. Escalate to Incident Response (IR)

---

Generated by **Ransomwatch** ✅
"""
        write_md(md_path, md)

        print("\n" + "=" * 70)
        print("🚨🚨🚨 CRITICAL ALERT: POSSIBLE RANSOMWARE ACTIVITY DETECTED 🚨🚨🚨")
        print(f"Incident: {incident_id}")
        print(f"Saved: {json_path}")
        print(f"Saved: {md_path}")
        print("=" * 70 + "\n")

    def detect_changes(self):
        current = snapshot_files(self.watch_path)

        prev_files = set(self.prev_snapshot.keys())
        curr_files = set(current.keys())

        created = curr_files - prev_files
        deleted = prev_files - curr_files

        # Created files
        for fp in created:
            self.add_event("CREATED", fp)

        # Deleted files
        for fp in deleted:
            self.add_event("DELETED", fp)

        # Modified files
        common = prev_files & curr_files
        for fp in common:
            if (
                current[fp]["mtime"] != self.prev_snapshot[fp]["mtime"]
                or current[fp]["size"] != self.prev_snapshot[fp]["size"]
            ):
                self.add_event("MODIFIED", fp)

        # Best-effort rename detection:
        # If a file disappears and another appears quickly, we treat as rename spike.
        if len(created) > 0 and len(deleted) > 0:
            renames = min(len(created), len(deleted))
            for fp in list(created)[:renames]:
                self.add_event("RENAMED", fp)

        self.prev_snapshot = current

    def run(self, poll_seconds=0.4):
        print("🛡️ Ransomwatch Detector starting...")
        print(f"📁 Watching: {os.path.abspath(self.watch_path)}")
        print("✅ Waiting for suspicious activity...\n")

        while True:
            self.detect_changes()

            # If we already fired, check cooldown
            if self.incident_triggered:
                if self.last_incident_time and (time.time() - self.last_incident_time >= self.cooldown_seconds):
                    print("\n✅ Cooldown complete — detector re-armed and monitoring again.\n")
                    self.incident_triggered = False
                    self.events.clear()

            # Normal monitoring mode
            if not self.incident_triggered:
                hit, summary, reasons = self.check_trigger()

                # live SOC-style counter output
                print_live_summary(summary, self.thresholds)

                if hit:
                    self.incident_triggered = True
                    self.last_incident_time = time.time()
                    self.generate_incident(summary, reasons)
                    print(f"⏳ Cooldown started: {self.cooldown_seconds}s (auto re-arm)\n")

            time.sleep(poll_seconds)


if __name__ == "__main__":
    cfg = load_config("config.json")
    detector = RansomwareDetector(cfg)
    detector.run()
