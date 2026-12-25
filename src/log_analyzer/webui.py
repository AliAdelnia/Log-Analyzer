"""Single page web interface for the Log Analyzer API."""

PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Log Analyzer</title>
<style>
    :root {
        color-scheme: light dark;
        --accent: #2563eb;
        --border: #d0d7e2;
        --muted: #5b6472;
    }

    * { box-sizing: border-box; }

    body {
        margin: 0;
        padding: 2rem 1rem;
        font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
        background: #f6f8fb;
        color: #1a1f29;
    }

    main {
        max-width: 760px;
        margin: 0 auto;
        background: #ffffff;
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 1.75rem;
    }

    h1 {
        margin: 0 0 0.35rem;
        font-size: 1.6rem;
    }

    .sub {
        margin: 0 0 1.5rem;
        color: var(--muted);
    }

    label {
        display: block;
        margin: 1rem 0 0.35rem;
        font-weight: 600;
        font-size: 0.92rem;
    }

    input, select, button {
        width: 100%;
        padding: 0.6rem 0.7rem;
        font: inherit;
        border: 1px solid var(--border);
        border-radius: 8px;
        background: #ffffff;
        color: inherit;
    }

    .hint {
        margin: 0.35rem 0 0;
        font-size: 0.8rem;
        color: var(--muted);
    }

    button {
        margin-top: 1.25rem;
        background: var(--accent);
        border-color: var(--accent);
        color: #ffffff;
        font-weight: 600;
        cursor: pointer;
    }

    button:disabled {
        opacity: 0.6;
        cursor: progress;
    }

    #status {
        min-height: 1.4rem;
        margin: 1rem 0 0;
        font-size: 0.92rem;
        color: var(--muted);
    }

    #status.error { color: #b91c1c; }

    pre, iframe {
        margin-top: 1rem;
        width: 100%;
        min-height: 16rem;
        border: 1px solid var(--border);
        border-radius: 8px;
        background: #0f172a;
        color: #e2e8f0;
        padding: 0.9rem;
        overflow: auto;
    }

    iframe { background: #ffffff; color: #1a1f29; }
</style>
</head>
<body>
<main>
    <h1>Log Analyzer</h1>
    <p class="sub">Choose a log file, pick a report format, and analyze it.
       The file is read in your browser and sent to this local server.</p>

    <form id="form">
        <label for="file">Log file</label>
        <input id="file" type="file" required>
        <p class="hint">Apache access logs, SSH auth logs, or both.
           Maximum file size: 1 MB.</p>

        <label for="format">Report format</label>
        <select id="format">
            <option value="json" selected>JSON</option>
            <option value="text">Text</option>
            <option value="csv">CSV</option>
            <option value="html">HTML</option>
        </select>

        <label for="token">API token (only if the server needs one)</label>
        <input id="token" type="password" autocomplete="off"
               placeholder="Leave empty for a local server without a token">

        <button id="submit" type="submit">Analyze</button>
    </form>

    <p id="status" role="status"></p>
    <pre id="output" hidden></pre>
    <iframe id="html-output" hidden sandbox title="HTML report"></iframe>
</main>

<script>
    const form = document.getElementById("form");
    const fileInput = document.getElementById("file");
    const formatInput = document.getElementById("format");
    const tokenInput = document.getElementById("token");
    const statusLine = document.getElementById("status");
    const output = document.getElementById("output");
    const htmlOutput = document.getElementById("html-output");
    const submitButton = document.getElementById("submit");

    function setStatus(message, isError) {
        statusLine.textContent = message;
        statusLine.className = isError ? "error" : "";
    }

    function hideOutput() {
        output.hidden = true;
        output.textContent = "";
        htmlOutput.hidden = true;
        htmlOutput.removeAttribute("srcdoc");
    }

    function showOutput(format, text) {
        if (format === "html") {
            htmlOutput.srcdoc = text;
            htmlOutput.hidden = false;
            return;
        }

        if (format === "json") {
            try {
                text = JSON.stringify(JSON.parse(text), null, 2);
            } catch (error) {
                // Show the raw text when the response is not valid JSON.
            }
        }

        output.textContent = text;
        output.hidden = false;
    }

    form.addEventListener("submit", async function (event) {
        event.preventDefault();

        const file = fileInput.files[0];

        if (!file) {
            setStatus("Choose a log file first.", true);
            return;
        }

        const format = formatInput.value;
        const headers = {"Content-Type": "application/json"};
        const token = tokenInput.value.trim();

        if (token) {
            headers["Authorization"] = "Bearer " + token;
        }

        hideOutput();
        setStatus("Analyzing " + file.name + "...");
        submitButton.disabled = true;

        try {
            const content = await file.text();
            const response = await fetch("/analyze", {
                method: "POST",
                headers: headers,
                body: JSON.stringify({log_content: content, format: format})
            });
            const text = await response.text();

            if (!response.ok) {
                let message = text;

                try {
                    message = JSON.parse(text).error || text;
                } catch (error) {
                    // Keep the raw response body.
                }

                setStatus("Error " + response.status + ": " + message, true);
                return;
            }

            showOutput(format, text);
            setStatus("Report ready.");
        } catch (error) {
            setStatus("Request failed: " + error.message, true);
        } finally {
            submitButton.disabled = false;
        }
    });
</script>
</body>
</html>
"""
