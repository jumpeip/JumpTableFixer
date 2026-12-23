# Builds test\src\tables.c for x64 and x86, optimized and not. Needs the MSVC Build Tools.
param([string]$Vc = "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build")
foreach ($arch in 'x64', 'x86') {
    $bat = Join-Path $Vc $(if ($arch -eq 'x64') { 'vcvars64.bat' } else { 'vcvars32.bat' })
    foreach ($opt in 'O2', 'Od') {
        $name = "tables_${arch}_$opt"; $dir = Join-Path $PSScriptRoot "bins\$name"
        New-Item -ItemType Directory -Force $dir | Out-Null
        cmd /c "`"$bat`" >nul 2>&1 && cd /d `"$dir`" && cl /nologo /$opt /GS- /Zi /MD /FAs /Fe:$name.exe `"$PSScriptRoot\src\tables.c`" /link /DEBUG /INCREMENTAL:NO" | Out-Null
        if (Test-Path "$dir\$name.exe") { "built $name" } else { "FAILED $name" }
    }
}
