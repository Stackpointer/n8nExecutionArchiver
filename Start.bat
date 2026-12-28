@echo off
setlocal
cd /d "%~dp0"
if not exist .env (
  echo Run Setup.bat first.
  pause
  exit /b 1
)
if not exist secrets\token.json (
  echo Run Setup.bat first.
  pause
  exit /b 1
)
docker compose up -d --build archiver
if errorlevel 1 (
  pause
  exit /b 1
)
docker compose logs --tail=30 archiver
pause
