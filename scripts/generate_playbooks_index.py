import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "portal" / "playbooks-index.json"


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
        documents.append(
            {
                "path": relative_path.as_posix(),
                "title": path.stem.replace("_", " ").replace("-", " "),
                "section": category,
                "tags": [category],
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
