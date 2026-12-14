@echo off
title EmailVerifier Pro v1.0 - Tetra Technology
cd /d "%~dp0"
py emailverifier-pro.py
if errorlevel 1 (
  echo.
  echo The app did not start. Try: python emailverifier-pro.py
  echo If 'py' is not recognized, install Python 3.9+ from python.org
  echo and tick "Add Python to PATH" during install.
  pause
)
