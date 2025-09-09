# CTI Dashboard — Starter Pack (Flask)

This is a starter skeleton for the **Cyber Threat Intelligence Dashboard** project.
It includes a minimal Flask backend, simple connectors (stubs) for AbuseIPDB/VirusTotal,
a MongoDB-friendly model, a basic frontend using Bootstrap + Chart.js, and Docker configs.

## What is included
- `app.py` — Flask application (routes: /, /lookup)
- `connectors/abuseipdb.py` — AbuseIPDB connector (stub; requires API key)
- `connectors/virustotal.py` — VirusTotal connector (stub; requires API key)
- `templates/` — Jinja2 templates for dashboard and lookup
- `static/` — CSS and JS (Chart.js via CDN)
- `requirements.txt` — Python dependencies
- `docker-compose.yml` and `Dockerfile` — quick local orchestration
- `.env.sample` — environment variables (do **not** commit secrets)

## Quickstart (local)
1. Install Python 3.10+ and Docker (optional).
2. Copy `.env.sample` to `.env` and fill API keys and Mongo URI.
3. Create virtualenv, install requirements:
   ```
   python -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```
4. Run MongoDB (local) or via Docker Compose:
   ```
   docker compose up -d mongo
   ```
5. Start the Flask app:
   ```
   export FLASK_APP=app.py
   export FLASK_ENV=development
   flask run --host=0.0.0.0 --port=8000
   ```
6. Open http://localhost:8000

## Notes
- Connectors are provided as stubs. Add your API keys to `.env` and enable actual HTTP calls.
- This starter focuses on structure and local testing; for production use FastAPI + Celery as described in the full guide.
