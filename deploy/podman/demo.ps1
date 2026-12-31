#requires -Version 5.1
<#
.SYNOPSIS
Démonstration Podman M0 de WinnieTrap sous Windows (machine Podman).

.DESCRIPTION
Construit (par défaut) les images du leurre et du sink, démarre les deux
conteneurs dans deux espaces réseau distincts, envoie la requête de
démonstration depuis l'espace réseau du leurre contre sa boucle locale,
vérifie l'arrivée de l'événement NDJSON dans le sink, l'absence de flux
sortant et la joignabilité de l'interface de test du sink sur 127.0.0.1 de
l'hôte, puis archive journaux, NDJSON, inspections et rapport dans
deploy\podman\out\<horodatage>\ (répertoire ignoré par git).

Références : ADR-0005 D7, D16, D19, D20.10 ; ADR-0004 D8.
Prérequis : Podman 5.8.x et machine Podman démarrée (podman machine start).
Le script NE démarre PAS la machine Podman.

.PARAMETER SkipBuild
Réutilise les images locales localhost/winnietrap-decoy:m0 et
localhost/winnietrap-sink:m0 sans les reconstruire.

.PARAMETER KeepResources
Conserve conteneurs (arrêtés), volumes et réseau après la démonstration.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File deploy\podman\demo.ps1
#>
param(
    [switch]$SkipBuild,
    [switch]$KeepResources
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Variables de configuration — à revoir avec l'agent moteur si nécessaire
# ---------------------------------------------------------------------------
$BuildImages = -not $SkipBuild
$Keep = [bool]$KeepResources

$DecoyImage = 'localhost/winnietrap-decoy:m0'
$SinkImage = 'localhost/winnietrap-sink:m0'
# Client HTTP épinglé par digest (servant uniquement à émettre la requête de
# démonstration dans l'espace réseau du leurre et à tester l'absence de route).
$DemoClientImage = 'docker.io/curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c'

$DecoyUid = '10001:10001'
$SinkUid = '10001:10001'

$ScriptDir = $PSScriptRoot
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..\..')).Path
$ContainerfileRel = 'deploy/podman/Containerfile'
$OutputRoot = Join-Path $ScriptDir 'out'

$RunId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$OutDir = Join-Path $OutputRoot $RunId
$ReportFile = Join-Path $OutDir 'report.txt'

$DecoyName = "wt-decoy-$RunId"
$SinkName = "wt-sink-$RunId"
$NetworkName = "wt-sink-net-$RunId"
$SpoolVolume = "wt-spool-$RunId"
$SocketVolume = "wt-socket-$RunId"
$SinkDataVolume = "wt-sink-data-$RunId"

# Chemins à l'intérieur des conteneurs (voir Containerfile).
$DecoyRulePath = '/opt/winnietrap/rules/WT-R-0001'
$DecoyProfilePath = '/opt/winnietrap/decoys/apache-2.4.49'
$DecoySchemaPath = '/opt/winnietrap/schema'
$SinkSchemaPath = '/opt/winnietrap/schema'
$SinkRulesPath = '/opt/winnietrap/rules'
$DecoySpoolDir = '/var/lib/winnietrap/spool'
$SocketDir = '/run/winnietrap'
$SocketPath = '/run/winnietrap/sink.sock'
$SinkDataDir = '/var/lib/winnietrap/sink'
$SinkNdjsonPath = '/var/lib/winnietrap/sink/events.ndjson'

# Harnais et réseau.
$DecoyHttpPort = 80
$SinkTestHostBind = '127.0.0.1'
$SinkTestHostPort = 18080
$SinkTestContainerPort = 18080
$WaitTimeoutSeconds = 30
$DemoRequestPath = '/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd'
$OutboundProbeUrl = 'http://192.0.2.1:80/'   # TEST-NET-1 (RFC 5737), jamais une cible réelle

# Options CLI des binaires : contrat D-033 (docs/plan.md).
$DecoyArgs = @(
    '--rule', $DecoyRulePath,
    '--decoy', $DecoyProfilePath,
    '--schema', $DecoySchemaPath,
    '--listen', "127.0.0.1:${DecoyHttpPort}",
    '--spool-dir', $DecoySpoolDir,
    '--sink-socket', $SocketPath,
    '--seed', '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
)
$SinkArgs = @(
    '--socket', $SocketPath,
    '--ndjson', $SinkNdjsonPath,
    '--test-listen', "0.0.0.0:${SinkTestContainerPort}",
    '--schema', $SinkSchemaPath,
    '--rules', $SinkRulesPath
)

# ---------------------------------------------------------------------------
# Fonctions utilitaires
# ---------------------------------------------------------------------------
function Invoke-PodmanRaw {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )
    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $out = $null
    try {
        $out = & podman @Arguments 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $oldEap
    }
    $lines = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $out) {
        foreach ($item in @($out)) {
            $lines.Add([string]$item)
        }
    }
    $lineArray = @($lines.ToArray())
    return [pscustomobject]@{
        Code  = [int]$exitCode
        Lines = $lineArray
        Text  = ($lineArray -join [Environment]::NewLine)
    }
}

function Invoke-Podman {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )
    $result = Invoke-PodmanRaw -Arguments $Arguments
    if ($result.Code -ne 0) {
        throw ("podman " + ($Arguments -join ' ') + " a échoué (code " + $result.Code + ") :" + [Environment]::NewLine + $result.Text)
    }
    return $result
}

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text
    )
    $encoding = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    [System.IO.File]::WriteAllText($Path, $Text, $encoding)
}

function Format-Bool {
    param([bool]$Value)
    if ($Value) { return 'true' }
    return 'false'
}

$ReportLines = [System.Collections.Generic.List[string]]::new()
function Write-Report {
    param([Parameter(Mandatory = $true)][string]$Line)
    $script:ReportLines.Add($Line)
    Write-Host $Line
}

function Test-TcpPort {
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutMs = 2000
    )
    $client = New-Object -TypeName System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($TargetHost, $Port, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $client.EndConnect($async)
            return $true
        }
        return $false
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

function Invoke-OutboundProbe {
    return Invoke-PodmanRaw -Arguments @(
        'run', '--rm', '--network', "container:${DecoyName}", $DemoClientImage,
        '-sS', '--max-time', '3', '-o', '/dev/null', $OutboundProbeUrl
    )
}

# ---------------------------------------------------------------------------
# Préparation de la sortie archivée et vérifications préalables
# ---------------------------------------------------------------------------
New-Item -ItemType Directory -Force -Path $OutputRoot | Out-Null
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$podmanCommand = Get-Command podman -ErrorAction SilentlyContinue
if ($null -eq $podmanCommand) {
    Write-Host 'ERREUR : podman introuvable sur le PATH.' -ForegroundColor Red
    exit 1
}
$info = Invoke-PodmanRaw -Arguments @('info')
if ($info.Code -ne 0) {
    Write-Host "ERREUR : Podman n'est pas joignable (machine Podman arrêtée ?)." -ForegroundColor Red
    Write-Host 'Démarrer la machine avec : podman machine start' -ForegroundColor Red
    Write-Host $info.Text -ForegroundColor Red
    exit 1
}
$versionResult = Invoke-PodmanRaw -Arguments @('version', '--format', '{{.Client.Version}}')
$podmanVersion = 'inconnue'
if ($versionResult.Code -eq 0) {
    $podmanVersion = $versionResult.Text.Trim()
}

Write-Report 'demonstration=winnietrap-m0-podman'
Write-Report "date_utc=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
Write-Report "run_id=$RunId"
Write-Report "hote=$([Environment]::OSVersion.VersionString)"
Write-Report "podman_version=$podmanVersion"
Write-Report "image_decoy=$DecoyImage"
Write-Report "image_sink=$SinkImage"
Write-Report "image_client_demo=$DemoClientImage"

$CapturedLogs = $false

try {
    # -----------------------------------------------------------------------
    # Construction des images (reproductible, depuis la racine du dépôt)
    # -----------------------------------------------------------------------
    if ($BuildImages) {
        Write-Report 'build_images=1'
        Push-Location $RepoRoot
        try {
            Write-Host 'Construction de l''image decoy...'
            $buildDecoy = Invoke-PodmanRaw -Arguments @('build', '--target', 'decoy', '--tag', $DecoyImage, '--file', $ContainerfileRel, '.')
            Write-Utf8NoBom -Path (Join-Path $OutDir 'build-decoy.log') -Text ($buildDecoy.Text + "`n")
            if ($buildDecoy.Code -ne 0) {
                throw "Construction de l'image decoy échouée (code $($buildDecoy.Code)) : $($buildDecoy.Text)"
            }
            Write-Host 'Construction de l''image sink...'
            $buildSink = Invoke-PodmanRaw -Arguments @('build', '--target', 'sink', '--tag', $SinkImage, '--file', $ContainerfileRel, '.')
            Write-Utf8NoBom -Path (Join-Path $OutDir 'build-sink.log') -Text ($buildSink.Text + "`n")
            if ($buildSink.Code -ne 0) {
                throw "Construction de l'image sink échouée (code $($buildSink.Code)) : $($buildSink.Text)"
            }
        }
        finally {
            Pop-Location
        }
    }
    else {
        Write-Report 'build_images=0'
    }

    # -----------------------------------------------------------------------
    # Ressources et démarrage : sink d'abord (il crée la socket), puis leurre
    # -----------------------------------------------------------------------
    $null = Invoke-Podman -Arguments @('volume', 'create', $SocketVolume)
    $null = Invoke-Podman -Arguments @('volume', 'create', $SinkDataVolume)
    $null = Invoke-Podman -Arguments @('volume', 'create', $SpoolVolume)
    # Réseau bridge dédié au sink, non interne : Podman rootless ne publie pas
    # de port sur un réseau --internal (voir README.md). Seul le sink y est
    # attaché ; le leurre est en --network none.
    $null = Invoke-Podman -Arguments @('network', 'create', $NetworkName)

    $sinkRunArgs = @(
        'run', '-d', '--name', $SinkName,
        '--read-only',
        '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16m',
        '--user', $SinkUid,
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges',
        '--pids-limit=64',
        '--memory=256m',
        '--cpus=1',
        '--network', $NetworkName,
        '--publish', "${SinkTestHostBind}:${SinkTestHostPort}:${SinkTestContainerPort}",
        '--volume', "${SinkDataVolume}:${SinkDataDir}:U",
        '--volume', "${SocketVolume}:${SocketDir}:U",
        $SinkImage
    ) + $SinkArgs
    $null = Invoke-Podman -Arguments $sinkRunArgs

    # Attente de la socket Unix créée par le sink.
    $deadline = [DateTime]::UtcNow.AddSeconds($WaitTimeoutSeconds)
    $socketReady = $false
    while ([DateTime]::UtcNow -lt $deadline) {
        $probe = Invoke-PodmanRaw -Arguments @('exec', $SinkName, 'sh', '-c', 'test -e "$1"', 'sh', $SocketPath)
        if ($probe.Code -eq 0) {
            $socketReady = $true
            break
        }
        $state = Invoke-PodmanRaw -Arguments @('inspect', '--format', '{{.State.Running}}', $SinkName)
        if ($state.Code -ne 0 -or $state.Text.Trim() -ne 'true') {
            $sinkLogs = Invoke-PodmanRaw -Arguments @('logs', $SinkName)
            throw "Le sink s'est arrêté avant de créer la socket.`n$($sinkLogs.Text)"
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $socketReady) {
        throw "Socket $SocketPath non créée dans le délai de ${WaitTimeoutSeconds}s."
    }
    Write-Report "sink_socket_creee=$SocketPath"

    # Leurré : réseau none (aucune route, aucune interface hors boucle locale),
    # aucun port publié, rootfs en lecture seule, utilisateur non root, toutes
    # capacités retirées. --sysctl abaisse le seuil de port non privilégié dans
    # le namespace réseau du conteneur pour permettre l'écoute sur le port 80 du
    # profil Apache sans ajouter de capacité.
    $decoyRunArgs = @(
        'run', '-d', '--name', $DecoyName,
        '--read-only',
        '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16m',
        '--user', $DecoyUid,
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges',
        '--pids-limit=64',
        '--memory=128m',
        '--cpus=1',
        '--sysctl', "net.ipv4.ip_unprivileged_port_start=${DecoyHttpPort}",
        '--network', 'none',
        '--volume', "${SpoolVolume}:${DecoySpoolDir}:U",
        '--volume', "${SocketVolume}:${SocketDir}:ro",
        $DecoyImage
    ) + $DecoyArgs
    $null = Invoke-Podman -Arguments $decoyRunArgs

    # -----------------------------------------------------------------------
    # Contrôles d'isolation et de configuration
    # -----------------------------------------------------------------------
    $netModeDecoy = (Invoke-Podman -Arguments @('inspect', '--format', '{{.HostConfig.NetworkMode}}', $DecoyName)).Text.Trim()
    $roDecoy = (Invoke-Podman -Arguments @('inspect', '--format', '{{.HostConfig.ReadonlyRootfs}}', $DecoyName)).Text.Trim()
    $userDecoy = (Invoke-Podman -Arguments @('inspect', '--format', '{{.Config.User}}', $DecoyName)).Text.Trim()
    $capDropDecoy = (Invoke-Podman -Arguments @('inspect', '--format', '{{.HostConfig.CapDrop}}', $DecoyName)).Text.Trim()
    $effCapsDecoy = (Invoke-Podman -Arguments @('inspect', '--format', '{{.EffectiveCaps}}', $DecoyName)).Text.Trim()
    $boundCapsDecoy = (Invoke-Podman -Arguments @('inspect', '--format', '{{.BoundingCaps}}', $DecoyName)).Text.Trim()
    $portsDecoy = (Invoke-PodmanRaw -Arguments @('port', $DecoyName)).Text.Trim()
    $netModeSink = (Invoke-Podman -Arguments @('inspect', '--format', '{{.HostConfig.NetworkMode}}', $SinkName)).Text.Trim()
    $networksSink = (Invoke-Podman -Arguments @('inspect', '--format', '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}', $SinkName)).Text.Trim()
    $roSink = (Invoke-Podman -Arguments @('inspect', '--format', '{{.HostConfig.ReadonlyRootfs}}', $SinkName)).Text.Trim()
    $userSink = (Invoke-Podman -Arguments @('inspect', '--format', '{{.Config.User}}', $SinkName)).Text.Trim()
    $capDropSink = (Invoke-Podman -Arguments @('inspect', '--format', '{{.HostConfig.CapDrop}}', $SinkName)).Text.Trim()
    $effCapsSink = (Invoke-Podman -Arguments @('inspect', '--format', '{{.EffectiveCaps}}', $SinkName)).Text.Trim()
    $boundCapsSink = (Invoke-Podman -Arguments @('inspect', '--format', '{{.BoundingCaps}}', $SinkName)).Text.Trim()
    $portsSink = (Invoke-Podman -Arguments @('port', $SinkName)).Text.Trim()

    $displayPortsDecoy = 'aucun'
    if ($portsDecoy.Length -gt 0) { $displayPortsDecoy = $portsDecoy }
    Write-Report "decoy_network_mode=$netModeDecoy"
    Write-Report "decoy_readonly_rootfs=$roDecoy"
    Write-Report "decoy_user=$userDecoy"
    Write-Report "decoy_cap_drop=$capDropDecoy"
    Write-Report "decoy_effective_caps=$effCapsDecoy"
    Write-Report "decoy_bounding_caps=$boundCapsDecoy"
    Write-Report "decoy_ports_publies=$displayPortsDecoy"
    Write-Report "sink_network_mode=$netModeSink"
    Write-Report "sink_networks=$networksSink"
    Write-Report "sink_readonly_rootfs=$roSink"
    Write-Report "sink_user=$userSink"
    Write-Report "sink_cap_drop=$capDropSink"
    Write-Report "sink_effective_caps=$effCapsSink"
    Write-Report "sink_bounding_caps=$boundCapsSink"
    Write-Report "sink_ports_publies=$(($portsSink -split "`r?`n") -join ';')"

    if ($netModeDecoy -ne 'none') { throw "Le leurre n'est pas en --network none ($netModeDecoy)." }
    if ($roDecoy -ne 'true') { throw 'Rootfs du leurre non en lecture seule.' }
    if ($roSink -ne 'true') { throw 'Rootfs du sink non en lecture seule.' }
    if ($portsDecoy.Length -ne 0) { throw "Un port du leurre est publié : $portsDecoy" }
    if ($networksSink -ne $NetworkName -or $netModeSink -in @('host', 'none')) { throw "Réseau du sink inattendu (mode=$netModeSink, réseaux=$networksSink)." }
    if ($portsSink -notmatch [regex]::Escape("${SinkTestHostBind}:${SinkTestHostPort}")) {
        throw "Interface de test du sink non publiée sur ${SinkTestHostBind}:${SinkTestHostPort}."
    }
    if ($portsSink -match '0\.0\.0\.0') { throw 'Interface de test du sink exposée sur 0.0.0.0.' }
    if ($userDecoy -notmatch '^10001') { throw "Utilisateur du leurre inattendu ($userDecoy)." }
    if ($userSink -notmatch '^10001') { throw "Utilisateur du sink inattendu ($userSink)." }
    if ($effCapsDecoy -ne '[]' -or $boundCapsDecoy -ne '[]') { throw "Capacités effectives du leurre non nulles (eff=$effCapsDecoy, bnd=$boundCapsDecoy)." }
    if ($effCapsSink -ne '[]' -or $boundCapsSink -ne '[]') { throw "Capacités effectives du sink non nulles (eff=$effCapsSink, bnd=$boundCapsSink)." }

    # Socket visible depuis le leurre (volume partagé monté en lecture seule)
    # et permissions restreintes (aucun bit groupe/autres).
    $decoySocketTypeResult = Invoke-PodmanRaw -Arguments @('exec', $DecoyName, 'stat', '-c', '%F', $SocketPath)
    $decoySocketType = $decoySocketTypeResult.Text.Trim()
    $sinkSocketModeResult = Invoke-PodmanRaw -Arguments @('exec', $SinkName, 'stat', '-c', '%a', $SocketPath)
    $sinkSocketMode = $sinkSocketModeResult.Text.Trim()
    Write-Report "decoy_socket_type=$decoySocketType"
    Write-Report "sink_socket_mode=$sinkSocketMode"
    if ($decoySocketType -ne 'socket') { throw "Socket non visible depuis le leurre ($decoySocketType)." }
    if ($sinkSocketMode -notmatch '^[0-7]00$') { throw "Permissions de socket non restreintes ($sinkSocketMode)." }

    # Joignabilité de l'interface de test du sink sur 127.0.0.1 de l'hôte.
    $deadline = [DateTime]::UtcNow.AddSeconds($WaitTimeoutSeconds)
    $sinkTestReachable = $false
    while ([DateTime]::UtcNow -lt $deadline) {
        if (Test-TcpPort -TargetHost $SinkTestHostBind -Port $SinkTestHostPort) {
            $sinkTestReachable = $true
            break
        }
        Start-Sleep -Milliseconds 300
    }
    Write-Report "sink_test_interface_joignable=$(Format-Bool $sinkTestReachable)"
    if (-not $sinkTestReachable) {
        throw "Interface de test du sink non joignable sur ${SinkTestHostBind}:${SinkTestHostPort}."
    }

    # Sonde d'absence de route sortante depuis l'espace réseau du leurre.
    $probeBefore = Invoke-OutboundProbe
    Write-Report "sonde_sortante_avant_requete_exit=$($probeBefore.Code)"
    if ($probeBefore.Code -eq 0) {
        throw "Une sortie réseau est possible depuis l'espace du leurre ($($probeBefore.Text))."
    }

    # -----------------------------------------------------------------------
    # Requête de démonstration émise depuis l'espace réseau du leurre (boucle
    # locale). Le conteneur client partage le namespace réseau du leurre.
    # -----------------------------------------------------------------------
    $responseFile = Join-Path $OutDir 'demo-response.txt'
    $deadline = [DateTime]::UtcNow.AddSeconds($WaitTimeoutSeconds)
    $httpOk = $false
    $demoResp = $null
    while ([DateTime]::UtcNow -lt $deadline) {
        $demoResp = Invoke-PodmanRaw -Arguments @(
            'run', '--rm', '--network', "container:${DecoyName}", $DemoClientImage,
            '-sS', '--max-time', '5', '--path-as-is', '-D', '-',
            "http://127.0.0.1:${DecoyHttpPort}${DemoRequestPath}"
        )
        Write-Utf8NoBom -Path $responseFile -Text ($demoResp.Text + "`n")
        if ($demoResp.Code -eq 0) {
            if ($demoResp.Text -match '(?m)^HTTP/1\.[01] 200') {
                $httpOk = $true
            }
            break
        }
        Start-Sleep -Milliseconds 300
    }
    Write-Report "requete_demo_http_200=$(Format-Bool $httpOk)"
    if (-not $httpOk) {
        if (Test-Path $responseFile) {
            Write-Host (Get-Content -Raw -Path $responseFile) -ForegroundColor Red
        }
        throw 'Réponse de démonstration non 200 ou leurre injoignable.'
    }

    # Attente de l'événement NDJSON accepté et écrit durablement par le sink.
    $deadline = [DateTime]::UtcNow.AddSeconds($WaitTimeoutSeconds)
    $ndjsonReady = $false
    while ([DateTime]::UtcNow -lt $deadline) {
        $probe = Invoke-PodmanRaw -Arguments @('exec', $SinkName, 'sh', '-c', 'test -s "$1"', 'sh', $SinkNdjsonPath)
        if ($probe.Code -eq 0) {
            $ndjsonReady = $true
            break
        }
        Start-Sleep -Milliseconds 300
    }
    Write-Report "sink_ndjson_present=$(Format-Bool $ndjsonReady)"
    if (-not $ndjsonReady) {
        throw "NDJSON du sink absent ou vide ($SinkNdjsonPath)."
    }

    # Seconde sonde sortante après l'entrée : aucun flux sortant déclenché.
    $probeAfter = Invoke-OutboundProbe
    Write-Report "sonde_sortante_apres_requete_exit=$($probeAfter.Code)"
    if ($probeAfter.Code -eq 0) {
        throw "Une sortie réseau est possible après l'entrée ($($probeAfter.Text))."
    }

    # -----------------------------------------------------------------------
    # Arrêt propre (le leurre vide son spool à l'arrêt), collecte et archivage
    # -----------------------------------------------------------------------
    $null = Invoke-Podman -Arguments @('stop', '-t', '10', $DecoyName)
    Start-Sleep -Seconds 1
    $null = Invoke-Podman -Arguments @('stop', '-t', '10', $SinkName)
    Start-Sleep -Seconds 1

    $decoyLogs = Invoke-PodmanRaw -Arguments @('logs', $DecoyName)
    Write-Utf8NoBom -Path (Join-Path $OutDir 'decoy.log') -Text ($decoyLogs.Text + "`n")
    $sinkLogs = Invoke-PodmanRaw -Arguments @('logs', $SinkName)
    Write-Utf8NoBom -Path (Join-Path $OutDir 'sink.log') -Text ($sinkLogs.Text + "`n")
    $inspectDecoy = Invoke-Podman -Arguments @('inspect', $DecoyName)
    Write-Utf8NoBom -Path (Join-Path $OutDir 'inspect-decoy.json') -Text ($inspectDecoy.Text + "`n")
    $inspectSink = Invoke-Podman -Arguments @('inspect', $SinkName)
    Write-Utf8NoBom -Path (Join-Path $OutDir 'inspect-sink.json') -Text ($inspectSink.Text + "`n")
    $null = Invoke-Podman -Arguments @('cp', "${SinkName}:${SinkNdjsonPath}", $OutDir)
    $CapturedLogs = $true

    $eventsFile = Join-Path $OutDir 'events.ndjson'
    if (-not (Test-Path $eventsFile)) {
        throw "Archive NDJSON absente ($eventsFile)."
    }
    if ((Get-Item $eventsFile).Length -eq 0) {
        throw "Archive NDJSON vide ($eventsFile)."
    }
    $eventsText = [System.IO.File]::ReadAllText($eventsFile, [System.Text.Encoding]::UTF8)
    $lines = @($eventsText -split "`r?`n" | Where-Object { $_.Trim().Length -gt 0 })
    $validJson = 0
    foreach ($line in $lines) {
        try {
            $null = $line | ConvertFrom-Json
            $validJson++
        }
        catch {
            # Ligne invalide comptée plus bas.
        }
    }
    $traversalPresent = $eventsText -match '"wt\.http\.path_traversal"'
    Write-Report "ndjson_lignes=$($lines.Count)"
    Write-Report "ndjson_json_valide_lignes=$validJson"
    Write-Report "ndjson_evenement_path_traversal=$(Format-Bool $traversalPresent)"
    if ($lines.Count -lt 1) { throw 'Aucun événement NDJSON.' }
    if ($validJson -ne $lines.Count) { throw "NDJSON invalide ($validJson lignes valides sur $($lines.Count))." }
    if (-not $traversalPresent) { throw 'Événement wt.http.path_traversal absent du NDJSON.' }

    Write-Report "sink_socket_chemin=$SocketPath"
    Write-Report "sink_ndjson_chemin=$SinkNdjsonPath"
    Write-Report "archive=$OutDir"
    Write-Report "ressources_conservees=$(Format-Bool $Keep)"
    Write-Report 'RESULTAT=succes'
    Write-Utf8NoBom -Path $ReportFile -Text (($ReportLines -join [Environment]::NewLine) + [Environment]::NewLine)
}
catch {
    $errorRecord = $_
    Write-Host ("ERREUR : " + $errorRecord.Exception.Message) -ForegroundColor Red
    if (-not $CapturedLogs) {
        $decoyCheck = Invoke-PodmanRaw -Arguments @('inspect', $DecoyName)
        if ($decoyCheck.Code -eq 0) {
            $logs = Invoke-PodmanRaw -Arguments @('logs', $DecoyName)
            Write-Utf8NoBom -Path (Join-Path $OutDir 'decoy.log') -Text ($logs.Text + "`n")
        }
        $sinkCheck = Invoke-PodmanRaw -Arguments @('inspect', $SinkName)
        if ($sinkCheck.Code -eq 0) {
            $logs = Invoke-PodmanRaw -Arguments @('logs', $SinkName)
            Write-Utf8NoBom -Path (Join-Path $OutDir 'sink.log') -Text ($logs.Text + "`n")
        }
    }
    $ReportLines.Add("ERREUR=$($errorRecord.Exception.Message)")
    $ReportLines.Add('RESULTAT=echec')
    Write-Utf8NoBom -Path $ReportFile -Text (($ReportLines -join [Environment]::NewLine) + [Environment]::NewLine)
    throw
}
finally {
    if (-not $Keep) {
        $null = Invoke-PodmanRaw -Arguments @('rm', '-f', $DecoyName, $SinkName)
        $null = Invoke-PodmanRaw -Arguments @('network', 'rm', '-f', $NetworkName)
        $null = Invoke-PodmanRaw -Arguments @('volume', 'rm', '-f', $SpoolVolume, $SocketVolume, $SinkDataVolume)
    }
}
