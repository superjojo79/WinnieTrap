#requires -Version 5.1
<#
Campagne de calibration T-012 (issue #8) - WT-R-0001 contre Apache httpd 2.4.49.
Rejouable sur la machine Podman locale; laboratoire isole --internal, sans port
publie, sans montage de l'hote. Aucun acces git. Sorties brutes hors suivi Git
sous deploy/podman/out/fingerprint-lab/<RunId> (repertoire ignore du worktree
par deploy/podman/.gitignore; pas physiquement hors du depot).
#>
param(
    [string]$RunId = '20270101',
    [int]$Rounds = 3,
    [string]$RawRoot = '',
    [switch]$SkipBuild,
    [switch]$SkipCleanup
)

$ErrorActionPreference = 'Stop'
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')

if ($Rounds -lt 3) { throw "Rounds doit etre >= 3 (valeur: $Rounds)" }

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$LabRoot = Join-Path $RepoRoot 'tools\fingerprint-lab'
if (-not $RawRoot) {
    $RawRoot = Join-Path $RepoRoot ("deploy\podman\out\fingerprint-lab\" + $RunId)
}
$NetworkName = "wt-cal-net-$RunId"
$VolumeName = "wt-cal-out-$RunId"
$ProbeImage = "wt-cal-probe:$RunId"
$RefImage = "wt-cal-apache-ref:$RunId"
$DecoyImage = 'localhost/winnietrap-decoy:m0'
$HostHeader = 'web-intranet-01'
$HostCommands = New-Object System.Collections.ArrayList

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function Add-HostCommand([string]$Description, [string[]]$PodmanArgs, [int]$ExitCode) {
    $entry = [ordered]@{
        description = $Description
        argv = @('podman') + $PodmanArgs
        exit_code = $ExitCode
    }
    [void]$HostCommands.Add($entry)
    Write-Utf8NoBom (Join-Path $RawRoot 'host-commands.json') (ConvertTo-Json -InputObject $HostCommands -Depth 8)
}

function Invoke-Podman {
    param(
        [Parameter(Mandatory=$true)][string[]]$PodmanArgs,
        [string]$Description = '',
        [switch]$AllowFail,
        [switch]$CaptureOnly
    )
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $out = & podman @PodmanArgs 2>&1 | Out-String
    $code = $LASTEXITCODE
    $ErrorActionPreference = $old
    if ($Description) { Add-HostCommand $Description $PodmanArgs $code }
    if ($code -ne 0 -and -not $AllowFail -and -not $CaptureOnly) {
        throw ("podman " + ($PodmanArgs -join ' ') + " a echoue (code $code): " + $out)
    }
    return @{ code = $code; output = $out.TrimEnd("`r","`n") }
}

function Get-Sha256File([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Assert-ManifestInputs {
    $manifestPath = Join-Path $LabRoot 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath)) { throw "manifest.json absent: $manifestPath" }
    $manifest = Get-Content -Raw -Encoding UTF8 -LiteralPath $manifestPath | ConvertFrom-Json
    foreach ($item in $manifest.locked_inputs) {
        $full = Join-Path $RepoRoot ($item.path -replace '/','\')
        if (-not (Test-Path -LiteralPath $full)) { throw "entree verrouillee absente: $($item.path)" }
        $actual = Get-Sha256File $full
        if ($actual -ne $item.sha256) { throw "hash manifeste different pour $($item.path): attendu $($item.sha256), mesure $actual" }
    }
    Write-Output "manifeste: $($manifest.locked_inputs.Count) entrees verrouillees verifiees"
    return $manifest
}

function Assert-ToolchainMatchesManifest($manifest) {
    $tcPath = Join-Path $RawRoot 'toolchain.probe-image.json'
    $tc = Get-Content -Raw -Encoding UTF8 -LiteralPath $tcPath | ConvertFrom-Json
    foreach ($prop in $manifest.toolchain.tools.PSObject.Properties) {
        $name = $prop.Name
        $expected = $prop.Value.sha256
        $actual = $tc.tools.$name.sha256
        if ($expected -ne $actual) { throw "hash outil different pour $name : manifeste=$expected image=$actual" }
    }
    foreach ($sig in @('nmap_os_db','nmap_service_probes','p0f_fp')) {
        $expected = $manifest.toolchain.signature_bases.$sig.sha256
        $actual = $tc.signature_bases.$sig.sha256
        if ($expected -ne $actual) { throw "hash base de signatures different pour $sig : manifeste=$expected image=$actual" }
    }
    if ($manifest.toolchain.signature_bases.nuclei_tarball.sha256 -ne $tc.signature_bases.nuclei_tarball.sha256) {
        throw "hash archive nuclei-templates different"
    }
    if ($manifest.toolchain.signature_bases.nuclei_tree.selected_tree_sha256 -ne $tc.signature_bases.nuclei_tree.selected_tree_sha256) {
        throw "hash selection nuclei-templates different"
    }
    if ($manifest.toolchain.signature_bases.whatweb_tree.tree_sha256 -ne $tc.signature_bases.whatweb_tree.tree_sha256) {
        throw "hash plugins whatweb different"
    }
    Write-Output "toolchain: versions, hashes d'executables et bases de signatures conformes au manifeste"
}

$manifest = $null
$imagesBefore = @()
$containersToClean = New-Object System.Collections.ArrayList
$networkCreated = $false
$volumeCreated = $false
$imagesBuilt = $false

try {
    if (Test-Path -LiteralPath $RawRoot) {
        if (@(Get-ChildItem -Force -LiteralPath $RawRoot | Select-Object -First 1).Count -gt 0) {
            throw "RawRoot existant non vide: $RawRoot (rejeu refuse pour eviter melange/ecrasement)"
        }
    }
    if (-not (Test-Path -LiteralPath $RawRoot)) { New-Item -ItemType Directory -Force -Path $RawRoot | Out-Null }
    $manifest = Assert-ManifestInputs

    $podmanClient = (Invoke-Podman -PodmanArgs @('version','--format','{{.Client.Version}}|{{.Server.Version}}|{{.Server.APIVersion}}') -Description 'podman version client/serveur').output
    $podmanInfoRaw = (Invoke-Podman -PodmanArgs @('info','--format','json') -Description 'podman info hote').output
    Write-Utf8NoBom (Join-Path $RawRoot 'host-info.json') ($podmanInfoRaw + "`n")
    $podmanInfoObj = $podmanInfoRaw | ConvertFrom-Json
    $podmanMachineInfo = @($podmanInfoObj.host.arch, $podmanInfoObj.host.os, $podmanInfoObj.host.kernel, $podmanInfoObj.host.networkBackend, $podmanInfoObj.host.security.rootless, $podmanInfoObj.host.ociRuntime.name) -join '|'
    $listenBefore = & powershell -NoProfile -Command "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess | ConvertTo-Json -Compress" 2>$null
    Write-Utf8NoBom (Join-Path $RawRoot 'host-listen-before.json') ($listenBefore -join "`n")

    # Verification des images de base / image leurre deja presentes (aucune suppression).
    $decoyInfo = Invoke-Podman -PodmanArgs @('image','inspect',$DecoyImage) -Description 'inspect image leurre existante'
    $decoyImageId = (Invoke-Podman -PodmanArgs @('image','inspect','--format','{{.Id}}',$DecoyImage) -Description 'id image leurre').output
    $decoyDigest = (Invoke-Podman -PodmanArgs @('image','inspect','--format','{{.Digest}}',$DecoyImage) -Description 'digest image leurre').output
    if ($decoyImageId -ne $manifest.decoy_image.id) {
        throw "ID image leurre different du manifeste: attendu $($manifest.decoy_image.id), mesure $decoyImageId"
    }
    if ($decoyDigest -ne $manifest.decoy_image.digest) {
        throw "digest image leurre different du manifeste: attendu $($manifest.decoy_image.digest), mesure $decoyDigest"
    }
    $imagesBefore = @((Invoke-Podman -PodmanArgs @('images','--format','{{.Repository}}:{{.Tag}} {{.ID}}') -Description 'inventaire images avant campagne').output -split "`r?`n" | Where-Object { $_ })

    if (-not $SkipBuild) {
        $script:buildLog = Join-Path $RawRoot 'host-build.log'
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        & podman build --layers -t $RefImage (Join-Path $LabRoot 'reference') 2>&1 | Out-File -Encoding utf8 -Append -FilePath $script:buildLog
        $refBuildCode = $LASTEXITCODE
        Add-HostCommand 'build image reference Apache 2.4.49' @('build','--layers','-t',$RefImage,(Join-Path $LabRoot 'reference')) $refBuildCode
        if ($refBuildCode -ne 0) { $ErrorActionPreference = $old; throw "build reference echoue (code $refBuildCode), voir host-build.log" }
        & podman build --layers -t $ProbeImage (Join-Path $LabRoot 'probe') 2>&1 | Out-File -Encoding utf8 -Append -FilePath $script:buildLog
        $probeBuildCode = $LASTEXITCODE
        Add-HostCommand 'build image sondes' @('build','--layers','-t',$ProbeImage,(Join-Path $LabRoot 'probe')) $probeBuildCode
        $ErrorActionPreference = $old
        if ($probeBuildCode -ne 0) { throw "build sondes echoue (code $probeBuildCode), voir host-build.log" }
        $imagesBuilt = $true
    } else {
        foreach ($img in @($RefImage,$ProbeImage)) {
            $chk = Invoke-Podman -PodmanArgs @('image','exists',$img) -AllowFail
            if ($chk.code -ne 0) { throw "image absente avec -SkipBuild: $img" }
        }
    }

    $tcRaw = (Invoke-Podman -PodmanArgs @('run','--rm','--network','none','--entrypoint','cat',$ProbeImage,'/opt/wt-cal/toolchain.json') -Description 'extraction toolchain image de sonde').output
    Write-Utf8NoBom (Join-Path $RawRoot 'toolchain.probe-image.json') ($tcRaw + "`n")
    Assert-ToolchainMatchesManifest $manifest

    $probeImageId = (Invoke-Podman -PodmanArgs @('image','inspect','--format','{{.Id}}',$ProbeImage) -Description 'id image sondes').output
    $refImageId = (Invoke-Podman -PodmanArgs @('image','inspect','--format','{{.Id}}',$RefImage) -Description 'id image reference').output

    # Reseau interne dedie, sans DNS (IPv6 desactive par defaut), aucun port publie.
    $netExists = (Invoke-Podman -PodmanArgs @('network','exists',$NetworkName) -AllowFail).code -eq 0
    if ($netExists) { throw "reseau deja present: $NetworkName (nettoyer avant rejeu)" }
    $volExists = (Invoke-Podman -PodmanArgs @('volume','exists',$VolumeName) -AllowFail).code -eq 0
    if ($volExists) { throw "volume deja present: $VolumeName (nettoyer avant rejeu)" }
    $netCreate = Invoke-Podman -PodmanArgs @('network','create','--internal','--disable-dns',$NetworkName) -Description 'creation reseau interne dedie'
    $networkCreated = $true
    $volCreate = Invoke-Podman -PodmanArgs @('volume','create',$VolumeName) -Description 'creation volume sorties brutes'
    $volumeCreated = $true
    Write-Utf8NoBom (Join-Path $RawRoot 'network.inspect.json') ((Invoke-Podman -PodmanArgs @('network','inspect',$NetworkName) -Description 'inspect reseau').output + "`n")

    for ($r = 1; $r -le $Rounds; $r++) {
        $refName = "wt-cal-ref-$RunId-r$r"
        $decoyName = "wt-cal-decoy-$RunId-r$r"
        $probeName = "wt-cal-probe-$RunId-r$r"
        $roundHostDir = Join-Path $RawRoot ("round-$r\host")
        New-Item -ItemType Directory -Force -Path $roundHostDir | Out-Null
        foreach ($n in @($refName,$decoyName,$probeName)) {
            $exists = (Invoke-Podman -PodmanArgs @('container','exists',$n) -AllowFail).code -eq 0
            if ($exists) { throw "conteneur deja present: $n (nettoyer avant rejeu)" }
        }
        # Conteneur de reference Apache 2.4.49
        $refRun = Invoke-Podman -PodmanArgs @('run','-d','--name',$refName,'--hostname',$HostHeader,'--network',$NetworkName,
            '--read-only','--tmpfs','/usr/local/apache2/logs:rw,size=16m','--tmpfs','/run:rw,size=4m',
            '--cap-drop=ALL','--cap-add=NET_BIND_SERVICE','--cap-add=SETUID','--cap-add=SETGID','--cap-add=CHOWN',
            '--security-opt=no-new-privileges','--pids-limit=128','--memory=256m','--cpus=1',$RefImage) -Description "demarrage reference manche $r"
        [void]$containersToClean.Add($refName)
        # Conteneur leurre non privilegie
        $decoyRun = Invoke-Podman -PodmanArgs @('run','-d','--name',$decoyName,'--hostname',$HostHeader,'--network',$NetworkName,
            '--read-only','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=16m','--user','10001:10001','--cap-drop=ALL',
            '--security-opt=no-new-privileges','--pids-limit=64','--memory=128m','--cpus=1',
            '--sysctl','net.ipv4.ip_unprivileged_port_start=80',$DecoyImage,
            '--rule','/opt/winnietrap/rules/WT-R-0001','--decoy','/opt/winnietrap/decoys/apache-2.4.49',
            '--schema','/opt/winnietrap/schema','--listen','0.0.0.0:80','--spool-dir','/tmp/spool',
            '--sink-socket','/tmp/sink.sock','--seed','000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f') -Description "demarrage leurre manche $r"
        [void]$containersToClean.Add($decoyName)
        # Conteneur de sonde (CAP_NET_RAW seul, racine dans userns rootless, racine fs lecture seule)
        $probeRun = Invoke-Podman -PodmanArgs @('run','-d','--name',$probeName,'--hostname','probe-cal-01','--network',$NetworkName,
            '--read-only','--tmpfs','/tmp:rw,nosuid,nodev,size=256m','--tmpfs','/root:rw,size=8m',
            '--cap-drop=ALL','--cap-add=NET_RAW','--security-opt=no-new-privileges',
            '--pids-limit=256','--memory=512m','--cpus=2','-v',($VolumeName + ':/out:rw'),
            '-e','HOME=/tmp','-e','TMPDIR=/tmp',$ProbeImage) -Description "demarrage sonde manche $r"
        [void]$containersToClean.Add($probeName)

        $refIp = (Invoke-Podman -PodmanArgs @('inspect','--format','{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',$refName) -Description "ip reference manche $r").output.Trim()
        $decoyIp = (Invoke-Podman -PodmanArgs @('inspect','--format','{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',$decoyName) -Description "ip leurre manche $r").output.Trim()
        $probeIp = (Invoke-Podman -PodmanArgs @('inspect','--format','{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',$probeName) -Description "ip sonde manche $r").output.Trim()
        if (-not $refIp -or -not $decoyIp -or -not $probeIp) { throw "adresses IP manquantes manche $r (ref=$refIp decoy=$decoyIp probe=$probeIp)" }
        Write-Output ("manche ${r}: ref=$refIp decoy=$decoyIp probe=$probeIp")

        # Preuves cote hote : aucun port publie, inspection complete.
        $inspectOut = (Invoke-Podman -PodmanArgs @('inspect',$refName,$decoyName,$probeName) -Description "inspect conteneurs manche $r").output
        Write-Utf8NoBom (Join-Path $roundHostDir 'containers.inspect.json') ($inspectOut + "`n")
        $portsOut = (Invoke-Podman -PodmanArgs @('ps','-a','--filter','name=wt-cal-','--format','{{.Names}}|{{.Ports}}|{{.Status}}') -Description "ports conteneurs wt-cal manche $r" -AllowFail).output
        Write-Utf8NoBom (Join-Path $roundHostDir 'wt-cal-ports.txt') ($portsOut + "`n")
        $portRef = (Invoke-Podman -PodmanArgs @('port',$refName) -Description "ports publies reference manche $r" -AllowFail).output
        $portDecoy = (Invoke-Podman -PodmanArgs @('port',$decoyName) -Description "ports publies leurre manche $r" -AllowFail).output
        $portProbe = (Invoke-Podman -PodmanArgs @('port',$probeName) -Description "ports publies sonde manche $r" -AllowFail).output
        Write-Utf8NoBom (Join-Path $roundHostDir 'published-ports.json') (ConvertTo-Json -InputObject ([ordered]@{ ref=$portRef; decoy=$portDecoy; probe=$portProbe }) -Depth 5)

        $execOut = Invoke-Podman -PodmanArgs @('exec',$probeName,'python3','/opt/wt-cal/scripts/run_round.py',
            '--round',$r.ToString(),'--out','/out','--ref-ip',$refIp,'--decoy-ip',$decoyIp,'--run-id',$RunId) -Description "execution sondes manche $r"
        Write-Utf8NoBom (Join-Path $roundHostDir 'run_round.stdout') ($execOut.output + "`n")

        # Journaux des cibles et de la sonde apres la manche.
        foreach ($pair in @(@($refName,'ref.log'),@($decoyName,'decoy.log'),@($probeName,'probe.log'))) {
            $logs = (Invoke-Podman -PodmanArgs @('logs',$pair[0]) -Description "logs $($pair[0]) manche $r" -AllowFail).output
            Write-Utf8NoBom (Join-Path $roundHostDir $pair[1]) ($logs + "`n")
        }
        $refState = (Invoke-Podman -PodmanArgs @('inspect','--format','{{.State.Status}}|{{.State.ExitCode}}',$refName) -Description "etat reference manche $r" -AllowFail).output
        $decoyState = (Invoke-Podman -PodmanArgs @('inspect','--format','{{.State.Status}}|{{.State.ExitCode}}',$decoyName) -Description "etat leurre manche $r" -AllowFail).output
        $probeState = (Invoke-Podman -PodmanArgs @('inspect','--format','{{.State.Status}}|{{.State.ExitCode}}',$probeName) -Description "etat sonde manche $r" -AllowFail).output
        Write-Utf8NoBom (Join-Path $roundHostDir 'container-states.txt') ("ref=$refState`ndecoy=$decoyState`nprobe=$probeState`n")

        if ($r -lt $Rounds) {
            foreach ($n in @($refName,$decoyName,$probeName)) {
                [void](Invoke-Podman -PodmanArgs @('rm','-f','-t','0',$n) -Description "arret froid conteneur $n" -AllowFail)
                [void]$containersToClean.Remove($n)
            }
        } else {
            $lastProbe = $probeName
        }
    }

    # Normalisation hors ligne dans le conteneur de sonde de la derniere manche.
    $normOut = Invoke-Podman -PodmanArgs @('exec',$lastProbe,'python3','/opt/wt-cal/scripts/normalize.py','--run-dir','/out','--out','/out/normalized.json','--rounds',$Rounds.ToString()) -Description 'normalisation des observations'
    Write-Output $normOut.output

    # Copie du volume de sorties brutes vers le repertoire ignore du worktree (hors suivi Git).
    $cpOut = Invoke-Podman -PodmanArgs @('cp',($lastProbe + ':/out/.'),($RawRoot + '\'))
    Write-Output "sorties brutes copiees vers $RawRoot"
    $listenAfter = & powershell -NoProfile -Command "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess | ConvertTo-Json -Compress" 2>$null
    Write-Utf8NoBom (Join-Path $RawRoot 'host-listen-after.json') ($listenAfter -join "`n")

    $meta = [ordered]@{
        run_id = $RunId
        completed_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        rounds = $Rounds
        network = $NetworkName
        raw_root = $RawRoot
        podman_version = $podmanClient
        podman_info = $podmanMachineInfo
        decoy_image = [ordered]@{ ref = $DecoyImage; id = $decoyImageId; digest = $decoyDigest }
        probe_image = [ordered]@{ ref = $ProbeImage; id = $probeImageId }
        reference_image = [ordered]@{ ref = $RefImage; id = $refImageId }
        probe_container_capabilities = @('NET_RAW')
        reference_capabilities = @('NET_BIND_SERVICE','SETUID','SETGID','CHOWN')
        decoy_capabilities = @()
        published_ports = @()
        host_header = $HostHeader
        p0f_capture_point = 'eth0 du conteneur de sonde wt-cal-probe-<RunId>-r<N> (namespace reseau interne dedie)'
    }
    Write-Utf8NoBom (Join-Path $RawRoot 'campaign-meta.json') (ConvertTo-Json -InputObject $meta -Depth 10)
    Write-Output ("campagne terminee: " + $RawRoot)
}
catch {
    Write-Output ("ECHEC CAMPAGNE: " + $_.Exception.Message)
    if (Test-Path -LiteralPath $RawRoot) {
        Write-Utf8NoBom (Join-Path $RawRoot 'campaign-failure.txt') ($_.Exception.ToString() + "`n")
    }
    throw
}
finally {
    if (-not $SkipCleanup) {
        $cleanupLines = New-Object System.Collections.ArrayList
        foreach ($n in @($containersToClean) + @()) {
            if ($n) {
                $rm = Invoke-Podman -PodmanArgs @('rm','-f','-t','0',$n) -Description "nettoyage conteneur $n" -AllowFail -CaptureOnly
                [void]$cleanupLines.Add("rm container $n code=$($rm.code)")
            }
        }
        # Filet de securite limite strictement aux noms de cette execution.
        for ($r = 1; $r -le $Rounds; $r++) {
            foreach ($prefix in @('wt-cal-ref','wt-cal-decoy','wt-cal-probe')) {
                $n = "$prefix-$RunId-r$r"
                $exists = (Invoke-Podman -PodmanArgs @('container','exists',$n) -AllowFail -CaptureOnly).code -eq 0
                if ($exists) {
                    $rm = Invoke-Podman -PodmanArgs @('rm','-f','-t','0',$n) -AllowFail -CaptureOnly
                    [void]$cleanupLines.Add("rm leftover container $n code=$($rm.code)")
                }
            }
        }
        if ($networkCreated) {
            $rm = Invoke-Podman -PodmanArgs @('network','rm','-f',$NetworkName) -AllowFail -CaptureOnly
            [void]$cleanupLines.Add("rm network $NetworkName code=$($rm.code)")
        }
        if ($volumeCreated) {
            $rm = Invoke-Podman -PodmanArgs @('volume','rm','-f',$VolumeName) -AllowFail -CaptureOnly
            [void]$cleanupLines.Add("rm volume $VolumeName code=$($rm.code)")
        }
        if ($imagesBuilt) {
            foreach ($img in @($ProbeImage,$RefImage)) {
                $rm = Invoke-Podman -PodmanArgs @('rmi','-f',$img) -AllowFail -CaptureOnly
                [void]$cleanupLines.Add("rmi $img code=$($rm.code)")
            }
        }
        if (Test-Path -LiteralPath $RawRoot) {
            $psAfter = (Invoke-Podman -PodmanArgs @('ps','-a','--format','{{.Names}}') -AllowFail -CaptureOnly).output
            $netAfter = (Invoke-Podman -PodmanArgs @('network','ls','--format','{{.Name}}') -AllowFail -CaptureOnly).output
            $volAfter = (Invoke-Podman -PodmanArgs @('volume','ls','--format','{{.Name}}') -AllowFail -CaptureOnly).output
            $imgAfter = (Invoke-Podman -PodmanArgs @('images','--format','{{.Repository}}:{{.Tag}} {{.ID}}') -AllowFail -CaptureOnly).output
            $wtLeft = @()
            foreach ($line in (($psAfter + "`n" + $netAfter + "`n" + $volAfter + "`n" + $imgAfter) -split "`r?`n")) {
                if ($line -match 'wt-cal-') { $wtLeft += $line }
            }
            $cleanupObj = [ordered]@{
                cleanup_policy = 'Seules les ressources wt-cal-* creees par cette execution sont supprimees; aucune image non wt-cal, aucun prune/reset.'
                actions = @($cleanupLines)
                images_before = @($imagesBefore)
                images_after = @($imgAfter -split "`r?`n" | Where-Object { $_ })
                remaining_wt_cal = @($wtLeft)
                containers = @($psAfter -split "`r?`n" | Where-Object { $_ })
                networks = @($netAfter -split "`r?`n" | Where-Object { $_ })
                volumes = @($volAfter -split "`r?`n" | Where-Object { $_ })
                images = @($imgAfter -split "`r?`n" | Where-Object { $_ })
            }
            Write-Utf8NoBom (Join-Path $RawRoot 'cleanup.json') (ConvertTo-Json -InputObject $cleanupObj -Depth 8)
        }
    }
}
