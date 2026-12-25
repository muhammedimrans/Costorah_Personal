# Install Costorah's agent (aineb-agent.exe) on Windows from the latest release, then start its guided setup.
#
#   irm https://personal.costorah.com/install.ps1 | iex
#
# The same as install.sh on macOS and Linux: downloads the signed release manifest, checks its Ed25519 signature
# (refusing a bad one), checks that it has not expired, downloads the prebuilt aineb-agent.exe (nothing is compiled),
# checks its SHA-256 against the manifest and puts it in %LOCALAPPDATA%\Programs\Costorah (COSTORAH_BIN_DIR to
# change), with no administrator rights. It adds that folder to your user PATH, then runs `aineb-agent setup`, which
# explains each step and asks before it changes anything (your agents' settings, the login task, your account).
#
# Settings, as environment variables set before the command:
#   $env:COSTORAH_SETUP_ARGS = '--yes'   arguments for setup (here: take every default without asking)
#   $env:COSTORAH_NO_SETUP = '1'         install only
# Works in Windows PowerShell 5.1 (built into Windows 10 and 11) and PowerShell 7.

& {
# >>> ed25519-ps (scripts/test-ed25519.ps1 tests it against RFC 8032)
# Ed25519 signature check (RFC 8032). Windows and .NET have no built-in Ed25519, so this is the arithmetic itself, with
# .NET's BigInteger and SHA-512. Verifying needs no secret, so plain arithmetic is fine here. Returns $true only for a
# valid signature over $Message by $PublicKey (32 bytes), with $Signature (64 bytes).
function Test-Ed25519Signature([byte[]]$PublicKey, [byte[]]$Signature, [byte[]]$Message) {
    if ($null -eq $Message) { $Message = [byte[]]@() }
    if ($null -eq $PublicKey -or $null -eq $Signature -or $PublicKey.Length -ne 32 -or $Signature.Length -ne 64) { return $false }
    $p = [System.Numerics.BigInteger]::Pow(2, 255) - 19
    $l = [System.Numerics.BigInteger]::Pow(2, 252) + [System.Numerics.BigInteger]::Parse('27742317777372353535851937790883648493')
    $d = [System.Numerics.BigInteger]::Parse('37095705934669439343138083508754565189542113879843219016388785533085940283555')
    $sqrtm1 = [System.Numerics.BigInteger]::Parse('19681161376707505956807079304988542015446066515923890162744021073123829784752')
    $two255 = [System.Numerics.BigInteger]::Pow(2, 255)
    # little-endian bytes to a non-negative integer (a 0 byte on top keeps BigInteger from reading a sign)
    $int = { param([byte[]]$b) [System.Numerics.BigInteger]::new([byte[]]($b + [byte]0)) }
    $md = { param($x) $r = [System.Numerics.BigInteger]::Remainder($x, $p); if ($r.Sign -lt 0) { $r + $p } else { $r } }
    $inv = { param($x) [System.Numerics.BigInteger]::ModPow((& $md $x), $p - 2, $p) }
    # points in extended coordinates (X, Y, Z, T); one formula adds and doubles. (PowerShell's variable names ignore
    # case, so no name here may differ from another only in case: $p is the prime.)
    $add = {
        param($pt1, $pt2)
        $a = & $md (($pt1[1] - $pt1[0]) * ($pt2[1] - $pt2[0]))
        $b = & $md (($pt1[1] + $pt1[0]) * ($pt2[1] + $pt2[0]))
        $c = & $md ($d * $pt1[3] * $pt2[3] * 2)
        $z = & $md ($pt1[2] * $pt2[2] * 2)
        $e = $b - $a; $f = $z - $c; $g = $z + $c; $h = $b + $a
        , @((& $md ($e * $f)), (& $md ($g * $h)), (& $md ($f * $g)), (& $md ($e * $h)))
    }
    $mul = {
        param($n, $pt)
        $acc = @([System.Numerics.BigInteger]::Zero, [System.Numerics.BigInteger]::One, [System.Numerics.BigInteger]::One, [System.Numerics.BigInteger]::Zero)
        $dbl = $pt
        while ($n.Sign -gt 0) {
            if (-not $n.IsEven) { $acc = & $add $acc $dbl }
            $dbl = & $add $dbl $dbl
            $n = [System.Numerics.BigInteger]::Divide($n, 2)
        }
        , $acc
    }
    $rBytes = [byte[]]$Signature[0..31]
    $s = & $int ([byte[]]$Signature[32..63])
    if ($s -ge $l) { return $false }
    $aInt = & $int $PublicKey
    $sign = [System.Numerics.BigInteger]::Divide($aInt, $two255)
    $y = [System.Numerics.BigInteger]::Remainder($aInt, $two255)
    if ($y -ge $p) { return $false }
    $u = & $md ($y * $y - 1)
    $v = & $md ($d * $y * $y + 1)
    $x2 = & $md ($u * (& $inv $v))
    $x = [System.Numerics.BigInteger]::ModPow($x2, [System.Numerics.BigInteger]::Divide($p + 3, 8), $p)
    if ((& $md ($x * $x - $x2)) -ne 0) { $x = & $md ($x * $sqrtm1) }
    if ((& $md ($x * $x - $x2)) -ne 0) { return $false }
    if ($x.IsZero -and $sign -eq 1) { return $false }
    $xOdd = -not $x.IsEven
    if ($xOdd -ne ($sign -eq 1)) { $x = $p - $x }
    $negA = @((& $md ($p - $x)), $y, [System.Numerics.BigInteger]::One, (& $md (($p - $x) * $y)))
    $bx = [System.Numerics.BigInteger]::Parse('15112221349535400772501151409588531511454012693041857206046113283949847762202')
    $by = [System.Numerics.BigInteger]::Parse('46316835694926478169428394003475163141307993866256225615783033603165251855960')
    $basePt = @($bx, $by, [System.Numerics.BigInteger]::One, (& $md ($bx * $by)))
    $sha = [System.Security.Cryptography.SHA512]::Create()
    $k = [System.Numerics.BigInteger]::Remainder((& $int $sha.ComputeHash([byte[]]($rBytes + $PublicKey + $Message))), $l)
    $sha.Dispose()
    $res = & $add (& $mul $s $basePt) (& $mul $k $negA)
    $zi = & $inv $res[2]
    $ex = & $md ($res[0] * $zi)
    $ey = & $md ($res[1] * $zi)
    $enc = $ey
    if (-not $ex.IsEven) { $enc = $enc + $two255 }
    return ($enc -eq (& $int $rBytes))
}
# <<< ed25519-ps

# everything runs inside this block and function, so `irm | iex` leaves nothing behind in your session and an error
# never closes your PowerShell window
function Install-Costorah {
    $ErrorActionPreference = 'Stop'
    # Invoke-WebRequest is many times slower with its progress bar on
    $ProgressPreference = 'SilentlyContinue'
    # Windows PowerShell 5.1 may still default to TLS 1.0; GitHub needs 1.2
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

    $releases = if ($env:COSTORAH_RELEASES) { $env:COSTORAH_RELEASES.TrimEnd('/') } else { 'https://github.com/muhammedimrans/Costorah_Personal/releases/latest/download' }
    # filled in by the release workflow; left as is in a checkout
    $pubkey = '@RELEASE_PUBKEY@'
    # only a checkout, which has no key of its own, takes one from outside
    if (-not $pubkey -or $pubkey.StartsWith('@')) { $pubkey = "$env:COSTORAH_RELEASE_PUBKEY" }
    $binDir = if ($env:COSTORAH_BIN_DIR) { $env:COSTORAH_BIN_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\Costorah' }

    if (-not $releases.StartsWith('https://')) { throw "refusing $releases`: not https" }
    # 64-bit Windows on Intel or AMD; Windows on ARM runs the x64 build through its built-in emulation
    $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    # @( ) around it: PowerShell turns a list of one into plain text, and $targets[0] would be its first letter
    $targets = @(switch ($arch) {
        'AMD64' { 'windows-x86_64' }
        'ARM64' { 'windows-aarch64'; 'windows-x86_64' }
        default { throw "Costorah needs 64-bit Windows (this is $arch)" }
    })

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("costorah-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $get = {
            param($url, $out)
            if (-not $url.StartsWith('https://')) { throw "refusing $url`: not https" }
            try { Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $out -MaximumRedirection 10 }
            catch { throw "could not download $url ($($_.Exception.Message))" }
        }
        & $get "$releases/manifest.json" (Join-Path $tmp 'manifest.json')
        $manifest = [IO.File]::ReadAllBytes((Join-Path $tmp 'manifest.json'))
        if ($pubkey) {
            & $get "$releases/manifest.json.sig" (Join-Path $tmp 'manifest.json.sig')
            try {
                $key = [Convert]::FromBase64String($pubkey.Trim())
                $sig = [Convert]::FromBase64String(([IO.File]::ReadAllText((Join-Path $tmp 'manifest.json.sig'))).Trim())
            } catch { throw 'the release signature or key is not valid base64; not installing' }
            if (-not (Test-Ed25519Signature $key $sig $manifest)) { throw 'the release signature does not match; not installing' }
            Write-Host 'Release signature checked.'
        } elseif ($env:COSTORAH_ALLOW_UNSIGNED -eq '1') {
            Write-Host 'No release key in this script; skipping the signature check because COSTORAH_ALLOW_UNSIGNED=1 (the SHA-256 is still checked).'
        } else {
            throw 'this copy of install.ps1 has no release key, so it cannot check the download. Use the one from https://personal.costorah.com/install.ps1 (for a test of your own, COSTORAH_ALLOW_UNSIGNED=1 installs without the check)'
        }

        try { $m = [Text.Encoding]::UTF8.GetString($manifest) | ConvertFrom-Json } catch { throw 'the release manifest is not valid JSON; not installing' }
        # an old signed manifest served again stops working once it expires (the agent's own updater checks the same)
        if ($null -eq $m.expires_at) { throw 'the release manifest has no expiry; not installing' }
        if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -ge [long]$m.expires_at) { throw 'the release manifest has expired (an old copy may have been served); not installing' }
        $file = $null
        foreach ($t in $targets) {
            $file = @($m.files) | Where-Object { $_.target -eq $t } | Select-Object -First 1
            if ($file) { break }
        }
        if (-not $file) { throw "release $($m.version) has no Windows build yet" }
        if ($file.target -ne $targets[0]) { Write-Host "Using the $($file.target) build (Windows runs it through its built-in emulation)." }
        if (-not ("$($file.sha256)" -match '^[0-9a-fA-F]{64}$')) { throw 'the release manifest has no usable checksum; not installing' }

        $exeTmp = Join-Path $tmp 'aineb-agent.exe'
        & $get "$($file.url)" $exeTmp
        $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $exeTmp).Hash
        if ($got -ne "$($file.sha256)".ToUpperInvariant()) { throw 'checksum mismatch; not installing' }

        New-Item -ItemType Directory -Force -Path $binDir | Out-Null
        $exe = Join-Path $binDir 'aineb-agent.exe'
        $old = Join-Path $binDir 'aineb-agent.exe.old'
        # Windows lets a running program's file be renamed but not replaced: move a running copy (the service) aside
        # first, then put the new one in its place
        if (Test-Path -LiteralPath $exe) {
            Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $old) { $old = Join-Path $binDir ("aineb-agent.exe." + [Guid]::NewGuid().ToString('N') + ".old") }
            Move-Item -LiteralPath $exe -Destination $old -Force
        }
        try { Move-Item -LiteralPath $exeTmp -Destination $exe -Force }
        catch {
            if (Test-Path -LiteralPath $old) { Move-Item -LiteralPath $old -Destination $exe -Force -ErrorAction SilentlyContinue }
            throw
        }
        Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
        # `aineb-run CMD` is the hard lock (the same program, run as `aineb-agent run CMD`)
        Set-Content -LiteralPath (Join-Path $binDir 'aineb-run.cmd') -Value "@`"%~dp0aineb-agent.exe`" run %*" -Encoding Ascii
        $ver = try { (& $exe version) 2>$null } catch { 'installed' }
        Write-Host "Installed $exe ($ver)."

        # the user PATH (no administrator rights needed); new terminals see it, and so does this one from now on
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $parts = @("$userPath" -split ';' | Where-Object { $_ })
        if (-not ($parts | Where-Object { $_.TrimEnd('\') -ieq $binDir.TrimEnd('\') })) {
            [Environment]::SetEnvironmentVariable('Path', (($parts + $binDir) -join ';'), 'User')
            Write-Host "Added $binDir to your PATH, so ``aineb-agent`` works in new terminals."
        }
        if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $binDir.TrimEnd('\') })) { $env:Path = "$env:Path;$binDir" }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    if ($env:COSTORAH_NO_SETUP -eq '1') {
        Write-Host 'Next: run `aineb-agent setup`.'
        return
    }
    Write-Host ''
    $setupArgs = @('setup') + @("$env:COSTORAH_SETUP_ARGS" -split '\s+' | Where-Object { $_ })
    & $exe @setupArgs
}

    try {
        Install-Costorah
        if ($PSCommandPath -and $LASTEXITCODE) { exit $LASTEXITCODE }
    } catch {
        Write-Host "costorah install: $($_.Exception.Message)" -ForegroundColor Red
        # run as a file (powershell -File install.ps1), say so in the exit code; piped into iex, keep the window open
        if ($PSCommandPath) { exit 1 }
    }
}
