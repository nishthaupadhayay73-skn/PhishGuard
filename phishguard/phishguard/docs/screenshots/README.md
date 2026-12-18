# Screenshots to capture (save here as PNG)

Capture these after running `python -m phishguard serve` and clicking **Run Demo**.
Tip: record a 20-second GIF of "Run Demo" (ScreenToGif on Windows, Peek on Linux) as `docs/demo.gif`.

## Required shots

| # | Filename | What to show |
|---|----------|-------------|
| 1 | `01-analyze-empty.png` | Fresh Analyze tab — empty result panel, type switcher visible |
| 2 | `02-url-high.png` | Analyze: `http://paypal.com@192.0.2.45/login` result — gauge filled red, findings list |
| 3 | `03-email-phishing.png` | Analyze: "phishing account suspended" sample — multiple findings, ML pill |
| 4 | `04-finding-drawer.png` | Finding drawer open on `EMAIL_REPLYTO_MISMATCH` — rule ID, advice, evidence |
| 5 | `05-dashboard-full.png` | Dashboard tab after Run Demo — KPI cards, donut chart, bar chart, feed |
| 6 | `06-cli-output.png` | Terminal: `phishguard url "http://paypal.com@192.0.2.45/login"` output |

## How to capture on Windows (ScreenToGif)
1. Run `python -m phishguard serve` and open http://127.0.0.1:8000.
2. Click Reset, then Run Demo.
3. Use ScreenToGif: select the browser window area → Record.
4. Stop after ~20 seconds and export as GIF to `docs/demo.gif`.
5. Add `![Demo](docs/demo.gif)` to the README after the Screenshots section.
