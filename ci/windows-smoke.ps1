$ErrorActionPreference = 'Stop'
$env:PATH = "$env:SystemRoot\System32"
$expected = (Get-Content corgi.exe.sha256).Split(' ')[0]
if ((Get-FileHash .\corgi.exe -Algorithm SHA256).Hash -ne $expected) {
    throw "Windows runner checksum mismatch"
}
$version = .\corgi.exe --version
if ($LASTEXITCODE -ne 0 -or $version -ne (Get-Content version.txt)) {
    throw "Unexpected Windows runner version: $version"
}
.\corgi.exe test --import-tests 1.tar.zst --results results.json
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$results = Get-Content -Raw results.json | ConvertFrom-Json
if ($results.harnesses.Count -ne 1 -or $results.harnesses[0].passed -ne 1) {
    throw "Expected one passing Windows test"
}
