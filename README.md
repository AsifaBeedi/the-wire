# The Wire

A local system monitoring dashboard with AI-assisted analysis. A lightweight collector samples system telemetry every few seconds and posts it to a local Flask server, which detects anomalies, maintains history, and serves a live dashboard with on-demand AI analysis of the machine's current state.

The application is designed for personal, single-machine use. The server binds to the loopback interface only and rejects any request that does not originate from localhost.

## Architecture

The project consists of three components:

| Component | Role |
|---|---|
| `collector.py` | Samples CPU, memory, disk, process, and network connection data using `psutil` and posts a snapshot to the server every 5 seconds. Cross-platform; each subsystem degrades independently if unavailable. |
| `server.py` | Flask application. Receives snapshots, runs alert detection, persists history and alerts to disk, and exposes the dashboard and JSON API. |
| `dashboard.html` | Single-page dashboard. Polls the metrics API every 5 seconds and renders live stat cards, CPU and memory charts, an AI analysis panel, and a filterable alert log. |

Data flow: `collector.py` → `POST /snapshot` → alert detection and persistence → `GET /metrics` → dashboard.

## Features

- Live CPU, memory, and disk utilization with rolling history charts.
- Alert detection for suspicious listening ports, sustained high CPU, critical memory usage, and near-full disks, with duplicate suppression.
- Exact port matching based on a structured list of listening ports reported by the collector, avoiding false positives from substring matches in connection text.
- AI analysis panel with three modes (Security, Performance, Learn) powered by the Groq API, each returning a structured, actionable response.
- Persistent history and alert state in `data/state.json`, restored automatically on server restart.
- Staleness detection: the dashboard reports WAITING when no data has arrived and STALE when the collector stops reporting.
- Severity filtering (High / Med / Low) on the alert log.
- JSON export of recent snapshots, history, and alerts for offline inspection.
- Localhost-only access enforcement on every request.

## Requirements

- Python 3.10 or later
- A Groq API key (optional; required only for the AI analysis panel)
- An internet connection for the dashboard's Chart.js CDN dependency

## Setup

1. Create and activate a virtual environment:

   ```
   python -m venv venv
   venv\Scripts\activate        # Windows
   source venv/bin/activate     # macOS / Linux
   ```

2. Install dependencies:

   ```
   pip install -r requirements.txt
   ```

3. Create a `.env` file in the project root with your Groq API key (optional):

   ```
   GROQ_API_KEY=your-key-here
   ```

   Without a key, the dashboard functions normally except that the AI analysis panel reports that analysis is unavailable.

## Running

Start the server and the collector in separate terminals:

```
python server.py
python collector.py
```

Then open http://localhost:8080 in a browser.

## API

All endpoints accept requests from localhost only; other origins receive `403 Forbidden`.

| Endpoint | Method | Description |
|---|---|---|
| `/` | GET | Serves the dashboard. |
| `/snapshot` | POST | Accepts a JSON telemetry snapshot from the collector. Returns `400` for non-object payloads. |
| `/metrics` | GET | Returns current values, rolling history, and the most recent alerts. |
| `/explain/<mode>` | GET | Returns AI analysis for `security`, `performance`, or `learn`. |
| `/export` | GET | Downloads recent snapshots, history, and alerts as a JSON file. |

## Testing

Run the test suite with:

```
python -m unittest -v tests.test_server
```

The suite covers alert detection and duplicate suppression, exact versus legacy port matching, state persistence across restarts, localhost enforcement, payload validation, and the export endpoint.

## Project Structure

```
thewire/
├── server.py           # Flask server: API, alert detection, persistence
├── collector.py        # Telemetry collector (psutil-based, cross-platform)
├── dashboard.html      # Single-page dashboard UI
├── tests/
│   └── test_server.py  # Server test suite
├── requirements.txt
├── data/               # Runtime state (created automatically, git-ignored)
└── .env                # API credentials (git-ignored)
```

## Security Notes

- The server binds to `127.0.0.1` and additionally rejects any request whose remote address is not a loopback address.
- Telemetry never leaves the machine except for the truncated system summary sent to the Groq API when an AI analysis is requested.
- Alert content is HTML-escaped before rendering in the dashboard.
