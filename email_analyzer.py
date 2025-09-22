import re

def parse_email_header(header_text):
    results = {}

    # Extract common fields
    fields = ["From", "To", "Subject", "Date", "Received-SPF", "Received"]
    for field in fields:
        match = re.findall(rf"^{field}: (.+)", header_text, re.MULTILINE | re.IGNORECASE)
        if match:
            results[field] = match

    # Extract IP addresses
    ip_matches = re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", header_text)
    results["IP Addresses"] = list(set(ip_matches))  # unique IPs

    # Basic spoofing check (very simple)
    spoof_flag = "Suspicious"
    if "Received-SPF" in results:
        if any("pass" in spf.lower() for spf in results["Received-SPF"]):
            spoof_flag = "Likely Legit"
    results["Spoof Check"] = spoof_flag

    return results


if __name__ == "__main__":
    print("=== Email Header Analyzer ===")
    file_path = input("Enter path to email header text file (or press Enter for sample.txt): ")
    if not file_path.strip():
        file_path = "sample.txt"

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            header_text = f.read()

        analysis = parse_email_header(header_text)

        print("\n--- Analysis Results ---")
        for key, value in analysis.items():
            if isinstance(value, list):
                print(f"{key}:")
                for v in value:
                    print(f"  - {v}")
            else:
                print(f"{key}: {value}")

    except FileNotFoundError:
        print("Error: File not found. Please check the path.")
