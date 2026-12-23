import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "portal" / "playbooks-index.json"

CATEGORY_TAGS = {
    "Linux": ["Linux", "Unix"],
    "MacOS": ["MacOS", "Unix"],
}

CONSOLIDATED_TAGS = {
    "Chrome_Extension_Installed_Outside_of_the_Webstore.md": ["Linux", "MacOS", "Windows"],
    "Chrome_Extension_Installed_with_DevTools_Permission.md": ["Linux", "MacOS", "Windows"],
    "Exfiltration_Over_Alternative_Protocol_Detected.md": ["NetworkDevices", "Windows"],
    "F_Secure_File_Infection_Detected.md": ["Linux", "MacOS", "Windows"],
    "F_Secure_Malware_Detection.md": ["Linux", "MacOS", "Windows"],
    "Internal_Malware_Worm_Outburst_SIEM_Correlation_Needed.md": ["Linux", "MacOS", "Windows"],
    "Malicious_Chrome_Extension_Detected.md": ["Linux", "MacOS", "Windows"],
    "Outbound_SMTP_from_Non_Mail_Server_Host_Possible_Spamming_Zombie.md": ["Linux", "MacOS", "NetworkDevices", "Windows"],
    "Possible_SQL_Injection_Attack_Detected.md": ["Linux", "MacOS", "NetworkDevices", "Windows"],
    "Potential_Phishing_Attack_Detected.md": ["Linux", "MacOS", "Windows"],
    "Successful_Login_Event_Time_Based_Filtering_in_SIEM_Needed.md": ["Linux", "Windows"],
    "System_Time_Modification_Detected.md": ["Linux", "MacOS", "Windows"],
    "Unix_Brute_Force_Attack_via_Non_Existent_Users.md": ["Linux", "MacOS", "Unix"],
    "Unix_User_Account_Deletion_Detected.md": ["Linux", "MacOS", "Unix"],
    "Unusual_SSH_Activity_Detected.md": ["Linux", "NetworkDevices", "Windows"],
    "VM_High_Risk_Vulnerability_on_Low_Impact_Assets.md": ["ESXi", "Windows"],
    "VM_High_Risk_Vulnerability_on_Medium_Impact_Assets.md": ["ESXi", "Windows"],
    "VM_Medium_Risk_Vulnerability_on_High_Impact_Assets.md": ["ESXi", "Windows"],
    "VM_Medium_Risk_Vulnerability_on_Low_Impact_Assets.md": ["ESXi", "Windows"],
    "VM_Medium_Risk_Vulnerability_on_Medium_Impact_Assets.md": ["ESXi", "Windows"],
    "Windows_Unix_Unauthorized_DNS_or_Hosts_File_Modification.md": ["Linux", "MacOS", "Unix", "Windows"],
}


def main():
    documents = []

    for path in ROOT.rglob("*.md"):
        relative_path = path.relative_to(ROOT)

        if ".git" in relative_path.parts or path.stem.lower() == "readme":
            continue

        parts = relative_path.parts
        if len(parts) > 2 and parts[0] == "Use Cases by Finding":
            category = parts[1]
        elif len(parts) > 1:
            category = parts[0]
        else:
            category = "General"
        tags = CONSOLIDATED_TAGS.get(path.name, CATEGORY_TAGS.get(category, [category]))
        documents.append(
            {
                "path": relative_path.as_posix(),
                "title": path.stem.replace("_", " ").replace("-", " "),
                "section": category,
                "tags": tags,
            }
        )

    documents.sort(key=lambda document: document["title"].casefold())
    OUTPUT.write_text(
        json.dumps(documents, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Generated {OUTPUT.name} with {len(documents)} playbooks.")


if __name__ == "__main__":
    main()
