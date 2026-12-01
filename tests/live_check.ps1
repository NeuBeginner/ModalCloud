param(
    [string]$base = 'https://usgoogl20266--modalcloud-web.us-east.modal.run',
    [string]$container = 'D:\AI\ModalCloud\tests\tmp\sample.modalcloud'
)

$ErrorActionPreference = 'Stop'

function Invoke-Check {
    param([string]$Name, [scriptblock]$Body)
    try {
        $result = & $Body
        Write-Output ("[OK]   {0} -> {1}" -f $Name, $result)
    } catch {
        Write-Output ("[FAIL] {0} -> {1}" -f $Name, $_.Exception.Message)
    }
}

Write-Output '=== 1. HEALTH ==='
$health = curl.exe -s -w '|%{http_code}' "$base/api/health"
Write-Output $health

Write-Output '=== 2. INDEX (SPA) ==='
$index = curl.exe -s -o NUL -w '%{http_code} %{content_type} %{size_download}' "$base/"
Write-Output $index

Write-Output '=== 3. UPLOAD CONTAINER ==='
$upload = curl.exe -s -w '|%{http_code}' -X POST -F "file=@$container" "$base/api/upload"
Write-Output $upload
$storedName = ($upload -split '\|')[0] | ConvertFrom-Json | Select-Object -ExpandProperty name
$encoded = [uri]::EscapeDataString($storedName)

Write-Output '=== 4. LIST FILES ==='
$list = curl.exe -s -w '|%{http_code}' "$base/api/files"
Write-Output $list

Write-Output '=== 5. DOWNLOAD + BYTE COMPARE ==='
$downloaded = 'D:\AI\ModalCloud\tests\tmp\downloaded.modalcloud'
$code = curl.exe -s -o $downloaded -w '%{http_code}' "$base/api/download/$encoded"
Write-Output "http=$code"
$h1 = (Get-FileHash $container -Algorithm SHA256).Hash
$h2 = (Get-FileHash $downloaded -Algorithm SHA256).Hash
Write-Output ("uploaded_sha256 = {0}" -f $h1)
Write-Output ("downloaded_sha256 = {0}" -f $h2)
Write-Output ("identical = {0}" -f ($h1 -eq $h2))

Write-Output '=== 6. TRAVERSAL ATTEMPTS (must be 404) ==='
Write-Output ("download_traversal = {0}" -f (curl.exe -s -o NUL -w '%{http_code}' "$base/api/download/..%2F..%2F..%2Fetc%2Fpasswd"))
Write-Output ("spa_traversal      = {0}" -f (curl.exe -s -o NUL -w '%{http_code}' "$base/..%2F..%2Fetc%2Fpasswd"))
Write-Output ("api_unknown        = {0}" -f (curl.exe -s -o NUL -w '%{http_code}' "$base/api/definitely-missing"))

Write-Output '=== 7. PLAINTEXT UPLOAD (must be 400) ==='
$plain = 'D:\AI\ModalCloud\tests\tmp\plain.txt'
Set-Content -Path $plain -Value 'open secret' -Encoding UTF8
Write-Output ("plaintext_upload = {0}" -f (curl.exe -s -o NUL -w '%{http_code}' -X POST -F "file=@$plain" "$base/api/upload"))

Write-Output '=== 8. DELETE ==='
Write-Output ("delete = {0}" -f (curl.exe -s -o NUL -w '%{http_code}' -X DELETE "$base/api/files/$encoded"))
Write-Output ("download_after_delete = {0}" -f (curl.exe -s -o NUL -w '%{http_code}' "$base/api/download/$encoded"))
Write-Output '=== 9. FINAL LIST ==='
curl.exe -s "$base/api/files"
