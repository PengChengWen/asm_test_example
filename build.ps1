$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
$previousGOOS = $env:GOOS
$previousGOARCH = $env:GOARCH
$previousCGO = $env:CGO_ENABLED
try {
    go test ./...
    if ($LASTEXITCODE -ne 0) { throw 'go test failed' }
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    go build -trimpath -o dist/asm-test.exe .
    if ($LASTEXITCODE -ne 0) { throw 'go build failed' }
    Copy-Item -LiteralPath 'config.example.json','cases.csv','ASM-认证与准入验收.md','README.md' -Destination dist
    $packageFiles = @(
        'all.go','all_test.go','setup.go','portal_api.go','windows_flow.go','flow_test.go','admin.go','auth.go', 'defaults.go', 'device.go', 'driver.go', 'edge.go', 'main.go', 'negative.go', 'observe.go',
        'preflight.go', 'users.go', 'register.go', 'register_test.go', 'installer.go', 'installer_windows.go', 'installer_other.go', 'installer_test.go',
        'secrets.go', 'secrets_windows.go', 'secrets_other.go', 'ui.go', 'ui.html',
        'defaults_test.go', 'device_test.go', 'edge_test.go', 'main_test.go', 'negative_test.go',
        'assisted_test.go','admin_test.go','admission_test.go', 'preflight_test.go', 'ui_test.go',
        'go.mod', 'go.sum', 'build.ps1', 'README.md', 'config.example.json', 'cases.csv',
        'ASM-认证与准入验收.md', 'dist/asm-test.exe'
    )
    Compress-Archive -LiteralPath $packageFiles -DestinationPath dist/asm-test-windows-x64.zip -Force
} finally {
    $env:GOOS = $previousGOOS
    $env:GOARCH = $previousGOARCH
    $env:CGO_ENABLED = $previousCGO
    Pop-Location
}
