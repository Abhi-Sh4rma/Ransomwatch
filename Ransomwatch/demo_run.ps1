Write-Host "🧼 Cleaning old demo files..." -ForegroundColor Cyan

Remove-Item ".\watch_folder\*" -Force -Recurse -ErrorAction SilentlyContinue
Remove-Item ".\output\*" -Force -Recurse -ErrorAction SilentlyContinue

Write-Host "✅ Starting detector..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$PWD'; python detector.py"

Start-Sleep -Seconds 2

Write-Host "🚨 Running simulator..." -ForegroundColor Yellow
python simulator.py

Write-Host "✅ Done. Check /output for reports." -ForegroundColor Green
