# Setup on Windows (PowerShell, inside this folder)

1. py -3.14 -m venv .venv
2. .\.venv\Scripts\Activate.ps1
   (if scripts are disabled: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned, then repeat)
3. python -m pip install --upgrade pip
4. pip install -r requirements.txt
5. Set-Content -Path .env -Value "OPENAI_API_KEY=sk-..." -Encoding ascii
6. Download trivy_<version>_windows-64bit.zip from
   https://github.com/aquasecurity/trivy/releases/latest and put trivy.exe in this folder
7. .\scripts\scan.ps1          -> should report data\trivy.json and data\bandit.json
8. python test_log_monitor.py  -> should print four incidents
