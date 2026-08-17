import psutil

# Suspicious keywords commonly associated with monitoring tools
suspicious_keywords = [
    "keylog",
    "keylogger",
    "keyboardhook",
    "inputlogger"
]

print("=" * 40)
print("       KEYLOGGER DETECTOR")
print("=" * 40)

found = False

for process in psutil.process_iter(["pid", "name"]):
    try:
        process_name = process.info["name"]

        if process_name:
            name = process_name.lower()

            for keyword in suspicious_keywords:
                if keyword in name:
                    print("\n⚠️ Suspicious process found!")
                    print("PID:", process.info["pid"])
                    print("Process:", process_name)

                    found = True

    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass

if not found:
    print("\n✅ No suspicious keylogger processes detected.")

print("\nScan completed.")