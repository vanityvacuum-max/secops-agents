# Runs both scanners by hand from the repo root: .\scripts\scan.ps1
.\trivy.exe fs --scanners vuln,misconfig,secret --format json --quiet demo\vulnerable_app > data\trivy.json
bandit -r demo\vulnerable_app -f json -q > data\bandit.json
Write-Host "Wrote data\trivy.json and data\bandit.json"
