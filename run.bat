@echo off
cd /d "%~dp0"
python -m venv .venv || goto :end
.venv\Scripts\pip install -r requirements.txt || goto :end
.venv\Scripts\python -m pytest -q || goto :end
echo Open http://127.0.0.1:5000
.venv\Scripts\python app.py
:end
pause
