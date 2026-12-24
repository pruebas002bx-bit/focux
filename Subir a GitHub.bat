@echo off
cd /d "%~dp0"
where pyw >nul 2>nul && (start "" pyw subir_git.py & exit /b)
where pythonw >nul 2>nul && (start "" pythonw subir_git.py & exit /b)
echo Python no esta instalado. Descargalo de https://www.python.org/downloads/
pause
