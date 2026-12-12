# SecureMailScope – Premium Dashboard (local development)

This frontend is a new presentation layer for the existing Revision 5.2 Python security engine. It does not replace or change the scoring model.

## Free tools used
- Python + FastAPI: local API and existing security checks
- React + Vite: browser interface
- Tailwind is not required in this first version; the interface uses local CSS.
- SQLite: existing monitoring database

Everything runs locally on your Windows PC. No hosting account or payment is required.

## Requirements
- Python 3.12 recommended (use the same version/environment that runs Revision 5.2)
- Node.js LTS (includes npm)
- VS Code

## 1. Install Python dependencies
Open PowerShell in the `securemailscope` project folder:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks activation, run:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## 2. Start the Python API
In the first VS Code terminal:
```powershell
uvicorn api:app --reload --host 127.0.0.1 --port 8000
```
Keep this terminal running. API health check: http://127.0.0.1:8000/api/health

## 3. Start the React dashboard
Open a second VS Code terminal and enter the frontend folder:
```powershell
cd frontend
npm install
npm run dev
```
Open the local address printed by Vite (normally http://127.0.0.1:5173).

## 4. Run tests
From the project root, in a terminal with the Python environment active:
```powershell
pytest -q
```
For a production frontend bundle:
```powershell
cd frontend
npm run build
```

## Notes and current limitations
- The React dashboard calls the Python API at `http://127.0.0.1:8000`.
- The API is deliberately bound to localhost. Do not expose this development server to the public internet.
- SMTP/MX TLS probing is optional in the scanner because some networks block outbound port 25. It is off by default in the interface.
- The Monitoring page reads and updates the existing SQLite watchlist. Recurring scans still use the existing Python scheduler (`python monitor.py run --every 60`).
- The dashboard uses the official rule-based score. ML comparison remains available in the Python report engine but is not presented as an authoritative verdict.
- Email uploads are limited to 5 MB and processed locally by the API.
- This is a local academic prototype, not a production multi-user service. Do not upload sensitive email content unless you are comfortable processing it locally.

## Visual theme
The dashboard uses a black / neon-green gaming-inspired theme. It is an original palette direction and does not use Razer branding or logos.
