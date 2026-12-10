function escapeHtml(value) {
    return value.replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}

function isSafeMarkdownUrl(url) {
    return /^(https?:\/\/|mailto:|\/(?!\/)|\.\/|\.\.\/|#)/i.test(url.trim());
}

function isLocalMarkdownImageUrl(url) {
    return /^(\/(?!\/)|\.\/|\.\.\/)/.test(url.trim());
}

function renderInline(value, escaped = false) {
    const tokens = [];
    const store = html => {
        const index = tokens.push(html) - 1;
        return `\u0000${index}\u0000`;
    };

    let text = escaped ? value : escapeHtml(value);

    text = text.replace(/`([^`]+)`/g, (_, code) =>
        store(`<code>${code}</code>`)
    );
    text = text.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, (_, alt, destination) => {
        if (!isLocalMarkdownImageUrl(destination)) {
            return alt;
        }
        return store(`<img src="${destination}" alt="${alt}">`);
    });
    text = text.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, label, destination) => {
        const url = destination.trim().split(/\s+/, 1)[0];
        if (!isSafeMarkdownUrl(url)) {
            return label;
        }
        return store(
            `<a href="${url}" target="_blank" rel="noopener noreferrer">${renderInline(label, true)}</a>`
        );
    });
    text = text.replace(/&lt;(https?:\/\/[^ >]+)&gt;/g, (_, url) =>
        store(`<a href="${url}" target="_blank" rel="noopener noreferrer">${url}</a>`)
    );

    text = text
        .replace(/\*\*(.+?)\*\*|__(.+?)__/g, (_, a, b) => `<strong>${a || b}</strong>`)
        .replace(/~~(.+?)~~/g, "<del>$1</del>")
        .replace(/\*([^*\n]+)\*/g, "<em>$1</em>")
        .replace(/\n/g, "<br>\n");

    return text.replace(/\u0000(\d+)\u0000/g, (_, index) => tokens[index]);
}

function splitTableRow(line) {
    return line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|")
        .map(cell => cell.trim());
}

function isTableSeparator(line) {
    return /^\s*\|?[\s:|-]+\|?\s*$/.test(line) &&
        splitTableRow(line).length > 0 &&
        splitTableRow(line).every(cell => /^:?-{3,}:?$/.test(cell));
}

function getListMatch(line) {
    const match = line.match(/^([ \t]*)([-+*]|\d+[.)])\s+(.*)$/);
    if (!match) {
        return null;
    }

    return {
        indent: match[1].replace(/\t/g, "    ").length,
        ordered: /^\d/.test(match[2]),
        content: match[3]
    };
}

function renderList(lines, start) {
    const first = getListMatch(lines[start]);
    const baseIndent = first.indent;
    const ordered = first.ordered;
    const items = [];
    let index = start;

    while (index < lines.length) {
        const current = getListMatch(lines[index]);
        if (!current || current.indent !== baseIndent || current.ordered !== ordered) {
            break;
        }

        const itemLines = [current.content];
        index++;

        while (index < lines.length) {
            const next = getListMatch(lines[index]);
            if (next && next.indent <= baseIndent) {
                break;
            }
            if (!lines[index].trim()) {
                if (getListMatch(lines[index + 1] || "")?.indent <= baseIndent) {
                    break;
                }
                itemLines.push("");
                index++;
                continue;
            }
            if (next || /^[ \t]/.test(lines[index])) {
                itemLines.push(lines[index].replace(new RegExp(`^[ \\t]{1,${baseIndent + 2}}`), ""));
                index++;
                continue;
            }
            break;
        }

        items.push(`<li>${renderBlocks(itemLines)}</li>`);
    }

    const tag = ordered ? "ol" : "ul";
    return {
        html: `<${tag}>${items.join("")}</${tag}>`,
        nextIndex: index
    };
}

function renderBlocks(lines) {
    let html = "";
    let index = 0;
    let inSigmaRule = false;

    while (index < lines.length) {
        const line = lines[index];
        if (!line.trim()) {
            index++;
            continue;
        }

        const fence = line.match(/^\s*(`{3,}|~{3,})\s*([\w+-]*)/);
        if (fence) {
            const code = [];
            index++;
            while (
                index < lines.length &&
                !new RegExp(`^\\s*${fence[1][0]}{${fence[1].length},}\\s*$`).test(lines[index])
            ) {
                code.push(lines[index]);
                index++;
            }
            if (index < lines.length) {
                index++;
            }
            const language = /^[\w+-]*$/.test(fence[2])
                ? ` class="language-${fence[2]}"`
                : "";
            const renderedCode = `<pre><code${language}>${escapeHtml(code.join("\n"))}</code></pre>`;
            html += inSigmaRule
                ? `
                    <div class="code-block">
                        <div class="code-actions">
                            <button type="button" class="code-action" data-code-action="wrap" aria-pressed="false">Wrap lines</button>
                            <button type="button" class="code-action" data-code-action="copy">Copy</button>
                        </div>
                        ${renderedCode}
                    </div>`
                : renderedCode;
            continue;
        }

        const heading = line.match(/^(#{1,6})\s+(.+?)\s*#*\s*$/);
        if (heading) {
            const level = heading[1].length;
            if (level <= 2) {
                inSigmaRule = level === 2 && heading[2].trim() === "Sigma Rule";
            }
            html += `<h${level}>${renderInline(heading[2])}</h${level}>`;
            index++;
            continue;
        }

        if (/^\s*(?:(?:\*[\s]*){3,}|(?:-[\s]*){3,}|(?:_[\s]*){3,})$/.test(line)) {
            html += "<hr>";
            index++;
            continue;
        }

        if (line.includes("|") && isTableSeparator(lines[index + 1] || "")) {
            const headers = splitTableRow(line);
            index += 2;
            let rows = "";
            while (index < lines.length && lines[index].includes("|")) {
                const cells = splitTableRow(lines[index]);
                rows += `<tr>${headers.map((_, column) =>
                    `<td>${renderInline(cells[column] || "")}</td>`
                ).join("")}</tr>`;
                index++;
            }
            html += `<table><thead><tr>${headers.map(cell =>
                `<th>${renderInline(cell)}</th>`
            ).join("")}</tr></thead><tbody>${rows}</tbody></table>`;
            continue;
        }

        if (/^\s*>/.test(line)) {
            const quote = [];
            while (index < lines.length && /^\s*>/.test(lines[index])) {
                quote.push(lines[index].replace(/^\s*> ?/, ""));
                index++;
            }
            html += `<blockquote>${renderBlocks(quote)}</blockquote>`;
            continue;
        }

        if (getListMatch(line)) {
            const list = renderList(lines, index);
            html += list.html;
            index = list.nextIndex;
            continue;
        }

        const paragraph = [line];
        index++;
        while (
            index < lines.length &&
            lines[index].trim() &&
            !/^\s*(`{3,}|~{3,}|>|#{1,6}\s)/.test(lines[index]) &&
            !getListMatch(lines[index]) &&
            !(lines[index].includes("|") && isTableSeparator(lines[index + 1] || "")) &&
            !/^\s*(?:(?:\*[\s]*){3,}|(?:-[\s]*){3,}|(?:_[\s]*){3,})$/.test(lines[index])
        ) {
            paragraph.push(lines[index]);
            index++;
        }
        html += `<p>${renderInline(paragraph.join("\n"))}</p>`;
    }

    return html;
}

function renderMarkdown(markdown) {
    return renderBlocks(markdown.replace(/\r\n?/g, "\n").split("\n"));
}
