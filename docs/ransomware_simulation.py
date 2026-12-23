"""Lab 12 SAFE ransomware-behaviour simulation.
Works ONLY inside ./dummy_test_folder with dummy files it creates itself.
It simulates mass file modification, detects it, alerts, and restores
from backup. It is NOT ransomware and never touches real files."""
import os, shutil

BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dummy_test_folder")
BACKUP = os.path.join(BASE, "backup")

def main():
    os.makedirs(BACKUP, exist_ok=True)
    # 1. Create dummy files + backup
    for i in range(10):
        p = os.path.join(BASE, f"dummy_{i}.txt")
        with open(p, "w") as f:
            f.write(f"dummy content {i}")
        shutil.copy(p, os.path.join(BACKUP, f"dummy_{i}.txt"))
    print("Created 10 dummy files and a backup.")

    # 2. Simulate unusual mass modification (rename copies in dummy folder)
    changed = 0
    for name in os.listdir(BASE):
        if name.startswith("dummy_") and name.endswith(".txt"):
            os.rename(os.path.join(BASE, name),
                      os.path.join(BASE, name + ".locked-sim"))
            changed += 1
    print(f"Simulation: {changed} dummy files were renamed.")

    # 3. Detection rule: many files changed at once = alert
    if changed >= 5:
        print("ALERT: unusual mass file modification detected "
              "(possible ransomware behaviour).")

    # 4. Recovery from backup
    for name in os.listdir(BASE):
        if name.endswith(".locked-sim"):
            os.remove(os.path.join(BASE, name))
    for name in os.listdir(BACKUP):
        shutil.copy(os.path.join(BACKUP, name), os.path.join(BASE, name))
    print("Recovery complete: dummy files restored from backup.")

if __name__ == "__main__":
    main()
