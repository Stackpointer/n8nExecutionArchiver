@echo off
setlocal
cd /d "%~dp0"
if not exist state mkdir state
if not exist secrets mkdir secrets
if not exist .env copy .env.example .env >nul
if not exist secrets\client_secret.json (
  echo Put your Google Desktop OAuth JSON in secrets\client_secret.json.
  echo See README.md: Google Cloud setup.
  start "" notepad .env
  pause
  exit /b 1
)
if not exist secrets\token.json (
  docker compose build authorize
  if errorlevel 1 goto failed
  echo Open the Google authorization URL printed below in your Windows browser.
  docker compose --profile setup run --rm --service-ports authorize
  if errorlevel 1 goto failed
)
echo Google OAuth ready. Check N8N_API_URL and N8N_API_KEY in .env.
start "" notepad .env
echo Save .env, then run Start.bat.
pause
exit /b 0
:failed
echo Setup failed; see Docker Compose output above.
pause
exit /b 1
