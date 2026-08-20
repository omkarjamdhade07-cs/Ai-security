@echo off
py -m pip install fastapi uvicorn[standard] pydantic python-multipart > install_log.txt 2>&1
echo Install exit code: %ERRORLEVEL% >> install_log.txt
