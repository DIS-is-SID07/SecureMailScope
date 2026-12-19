# SecureMailScope local integration patch

This patch updates the supplied frontend and backend files to support:

- Ollama-generated domain scan summaries (with the existing template fallback).
- Monitoring settings persisted in the existing SQLite monitoring database.
- Automatic scheduled monitoring owned by the FastAPI process.
- Dashboard controls to enable/pause monitoring and choose an interval.
- Manual scan-all and per-domain scan actions from the Monitoring page.

## Files to replace

Back up your project first, then replace these files:

- `frontend/src/main.jsx`
- `frontend/src/style.css`
- `api.py`
- `monitor.py`

Do not replace `ai_layer.py`, `scoring.py`, `checks.py`, or the model files.

## Run locally

Terminal 1 (project root):

```bash
ollama serve
```

If Ollama is already running as a Windows background service, this command may say the port is already in use; in that case, leave the existing Ollama service running.

Terminal 2 (project root):

```bash
uvicorn api:app --reload --host 127.0.0.1 --port 8000
```

Terminal 3:

```bash
cd frontend
npm run dev
```

Open `http://localhost:5173`.

## Ollama model

The supplied `ai_layer.py` defaults to `llama3.2` and `http://localhost:11434/api/generate`.
The scan API now requests Ollama summaries by default. If Ollama is unavailable, the scan still completes and the existing template summary is used.

## Monitoring behavior

- Monitoring is disabled by default after first install.
- Enable it in the Monitoring page and choose one of the available intervals.
- The first scheduled pass occurs after the selected interval.
- Use **Scan all now** for an immediate pass, or **Scan** beside one domain for an immediate single-domain check.
- The computer and FastAPI process must remain running for scheduled checks.
- Settings are stored in the same SQLite database as monitoring history.
- Do not run multiple Uvicorn worker processes for this local scheduler; use the single-worker command above.

## Important deployment note

This patch is designed for the local presentation setup. It does not make your laptop's Ollama or SQLite monitoring database available to the Render deployment.
