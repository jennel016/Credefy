@echo off
REM Starts the three Credefy nodes, each in its own window. Keep this file next to manage.py.
cd /d "%~dp0"
start "Node A - Barangay (port 8000)" cmd /k "call venv\Scripts\activate && set "NODE=A"&& python manage.py runserver 0.0.0.0:8000"
start "Node B - School (port 8001)" cmd /k "call venv\Scripts\activate && set "NODE=B"&& python manage.py runserver 0.0.0.0:8001"
start "Node C - Verifying Institution (port 8002)" cmd /k "call venv\Scripts\activate && set "NODE=C"&& python manage.py runserver 0.0.0.0:8002"