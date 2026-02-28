import os
import time
import random
import string

WATCH_FOLDER = "watch_folder"

RANSOM_NOTE_NAME = "README_RESTORE_FILES.txt"
LOCKED_EXT = ".locked"


def ensure_watch_folder():
    os.makedirs(WATCH_FOLDER, exist_ok=True)


def random_text(size=200):
    chars = string.ascii_letters + string.digits + " "
    return "".join(random.choice(chars) for _ in range(size))


def create_dummy_files(count=70):
    print(f"[SIM] Creating {count} dummy files...")
    for i in range(count):
        fname = f"document_{i:03d}.txt"
        path = os.path.join(WATCH_FOLDER, fname)
        with open(path, "w", encoding="utf-8") as f:
            f.write(random_text(800))
    print("[SIM] Dummy files created ✅")


def rename_files_to_locked(delay=0.01):
    print("[SIM] Renaming files rapidly to simulate encryption...")
    files = [f for f in os.listdir(WATCH_FOLDER) if f.endswith(".txt")]

    for f in files:
        old_path = os.path.join(WATCH_FOLDER, f)
        new_path = os.path.join(WATCH_FOLDER, f + LOCKED_EXT)

        try:
            os.rename(old_path, new_path)
        except Exception:
            pass

        time.sleep(delay)

    print("[SIM] Rename spike done ✅")


def drop_ransom_note():
    print("[SIM] Dropping ransom note...")
    note_path = os.path.join(WATCH_FOLDER, RANSOM_NOTE_NAME)
    content = """YOUR FILES HAVE BEEN LOCKED!

This is a SAFE ransomware-style simulation for SOC demo.
No real encryption is happening.

Actions:
- Disconnect from network
- Contact your SOC / IR team
"""
    with open(note_path, "w", encoding="utf-8") as f:
        f.write(content)

    print("[SIM] Ransom note created ✅")


def modify_locked_files(sample=30):
    print("[SIM] Modifying some locked files quickly...")
    locked_files = [f for f in os.listdir(WATCH_FOLDER) if f.endswith(LOCKED_EXT)]
    random.shuffle(locked_files)

    for f in locked_files[:sample]:
        path = os.path.join(WATCH_FOLDER, f)
        try:
            with open(path, "a", encoding="utf-8") as file:
                file.write("\n" + random_text(250))
        except Exception:
            pass

    print("[SIM] Modification burst done ✅")


if __name__ == "__main__":
    ensure_watch_folder()

    print("\n🚨 Starting SAFE ransomware-style simulation...\n")
    time.sleep(1)

    create_dummy_files(count=70)
    time.sleep(0.4)

    rename_files_to_locked(delay=0.01)
    time.sleep(0.2)

    drop_ransom_note()
    time.sleep(0.2)

    modify_locked_files(sample=30)

    print("\n✅ Simulation complete. Check detector output + output reports.\n")
