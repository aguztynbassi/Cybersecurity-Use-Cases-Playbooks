# Change History

This file summarizes the changes made to the portal and project structure.

## 2026-12-23 — Consolidated Playbooks and Platform Tags

- Consolidated 21 repeated playbook filenames by keeping the most extensive version of each and removing 34 redundant files.
- Added platform tags for consolidated, cross-platform playbooks, and added `Unix` tags to Linux and macOS playbooks.
- Regenerated `portal/playbooks-index.json` with platform tags for all 1,080 indexed playbooks.
- Updated the category counts in `README.md`.
- Verified that no repeated Markdown filenames remain under `Use Cases by Finding/`.

## Local Portal with No External Dependencies

- Removed GitHub API calls used to list playbooks and download their files.
- The portal now loads `portal/playbooks-index.json` and reads Markdown files directly from the local folders.
- Added `scripts/generate_playbooks_index.py`, which scans the repository's Markdown files and generates the local index with each file's title, path, category, and tag.
- Removed the `marked` dependency loaded from a CDN. `portal/markdown.js` renders headings, paragraphs, lists, tables, links, and code blocks locally, and escapes HTML in the documents.
- The portal must be opened through a local web server because browsers restrict access to other files when `index.html` is opened with `file://`.

## Tag Input Filters

- Categories are generated from the folders under `Use Cases by Finding/`.
- Replaced the dropdown menu with a tag input that suggests categories.
- Add categories or keywords by pressing Enter or a comma, remove them with the `×` button, and clear all filters with “Clear Filters”.
- You can also add a category by clicking a playbook's tag.
- Multiple categories are combined as alternatives (OR); all keyword filters must match (AND).

## Project Structure

- Moved `index.html`, `markdown.js`, and `playbooks-index.json` into `portal/`.
- Moved the index generator into `scripts/`.
- The playbook and MITRE resource folders remain in the repository root.
- Updated portal and generator paths, along with the instructions in `README.md`, to reflect the new structure.

```text
.
├── Mitre Attack Framework/
├── Use Cases by Finding/
├── portal/
│   ├── index.html
│   ├── markdown.js
│   └── playbooks-index.json
├── scripts/
│   └── generate_playbooks_index.py
├── docker-compose.yml
├── HISTORY.md
└── README.md
```

## Running the Portal

With Docker Compose:

```bash
docker compose up
```

Open [http://localhost:8000/portal/](http://localhost:8000/portal/) and stop the service with `Ctrl+C` or `docker compose down`. The repository is mounted read-only and the port is restricted to the local machine.

Without Docker:

```bash
python3 -m http.server 8000
```

Then open [http://localhost:8000/portal/](http://localhost:8000/portal/).

To regenerate the index after adding or removing playbooks:

```bash
python3 scripts/generate_playbooks_index.py
```

## Validation

- Verified in Chromium that the portal loads the local index, opens and renders playbooks, and supports category suggestions, combined filters, removing tags, and clearing filters.
- The index contains 1,113 playbooks.
- `docker compose` could not be run in the development environment because Docker is not installed.
