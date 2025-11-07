<#
.SYNOPSIS
  BulkBIOSUpdater.ps1
  Script PowerShell pour automatiser, de façon prudente, le déploiement de mises à jour BIOS
  sur des postes HP en s'appuyant sur les utilitaires / firmwares officiels fournis par HP.

.NOTES / DISCLAIMER (lire attentivement)
  - Ce script N'EST PAS affilié à HP Inc. HP et ses outils restent la propriété de HP.
  - NE REDISTRIBUE PAS les fichiers BIOS (firmwares) sans l'accord/licence appropriée.
  - Les mises à jour BIOS comportent un risque : un échec peut rendre une machine inutilisable.
  - TESTEZ sur un LAB avant tout déploiement massif.
  - Utilisation à vos risques : fournie "as-is", sans garantie.
  - Exécuter ce script en tant qu'administrateur.

.PARAMETER FirmwareDir
  Dossier local (ou chemin réseau accessible) contenant les firmwares officiels (fichiers HP .exe / .bin).
  Ne met pas les firmwares dans un ZIP. Le script attend des fichiers nominés.

.PARAMETER MappingCsv
  CSV mapping (ModelPattern, FirmwareFileName, TargetVersion, OptionalHash). Exemple de ligne:
    "HP ProBook 450 G7","HP-450G7-BIOS-1.2.3.exe","1.2.3","SHA256:abcd..."

.PARAMETER Targets
  Liste d'ordinateurs (nom d'hôte) ou chemin à un fichier texte. Par défaut = local.

.PARAMETER WhatIf
  Mode simulation. Par défaut activé. Le script n'exécute pas la commande d'update si WhatIf est présent.

.PARAMETER ForceUnsigned
  Permet d'exécuter un firmware non signé après avertissement.

.PARAMETER LogPath
  Chemin du fichier log. Par défaut ./BulkBIOSUpdater.log

.PARAMETER ConcurrentSessions
  Nombre de sessions distantes simultanées (default 8)

.EXAMPLE
  .\BulkBIOSUpdater.ps1 -FirmwareDir "\\fileserver\firmwares\hp" -MappingCsv ".\mapping.csv" -Targets "host1","host2" -WhatIf

  NOTE: Test en --WhatIf avant tout.

#>

param(
    [Parameter(Mandatory=$true)]
    [string]$FirmwareDir,

    [Parameter(Mandatory=$true)]
    [string]$MappingCsv,

    [Parameter(Mandatory=$false)]
    [string[]]$Targets = @("localhost"),

    [switch]$WhatIf = $true,

    [switch]$ForceUnsigned = $false,

    [string]$LogPath = ".\BulkBIOSUpdater.log",

    [int]$ConcurrentSessions = 8
)

# -----------------------
# Helpers & Préchecks
# -----------------------
function Log {
    param($Message, $Level="INFO")
    $time = (Get-Date).ToString("s")
    $line = "$time [$Level] $Message"
    Write-Host $line
    Add-Content -Path $LogPath -Value $line
}

function Ensure-HPModule {
    param(
        [switch]$InstallIfMissing = $true
    )
    try {
        if (-not (Get-Module -ListAvailable -Name HPCMSL)) {
            if ($InstallIfMissing) {
                Log "HPCMSL non présent. Tentative d'installation depuis PSGallery..."
                # Nécessite exécution en tant qu'admin et accès internet sur la machine
                Install-Module -Name HPCMSL -Scope AllUsers -Force -AllowClobber -ErrorAction Stop
            } else {
                Log "HPCMSL non trouvé et installation automatique désactivée."
                return $false
            }
        }
        Import-Module HPCMSL -ErrorAction Stop
        Log "HPCMSL importé avec succès."
        return $true
    } catch {
        Log "Erreur import/installation HPCMSL: $_" "ERROR"
        return $false
    }
}

function Ensure-Admin {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
    if (-not $isAdmin) {
        throw "Ce script doit être exécuté en tant qu'administrateur."
    }
}

# Vérifier existence dossier firmware & mapping
if (-not (Test-Path $FirmwareDir)) { throw "FirmwareDir introuvable : $FirmwareDir" }
if (-not (Test-Path $MappingCsv)) { throw "MappingCsv introuvable : $MappingCsv" }

Ensure-Admin
Log "Démarrage du script. WhatIf=$WhatIf, Targets=$($Targets -join ',')"

# Charger mapping
try {
    $mapping = Import-Csv -Path $MappingCsv -ErrorAction Stop
    # Expected CSV columns: ModelPattern,FirmwareFileName,TargetVersion,OptionalHash
} catch {
    throw "Impossible de lire le mapping CSV : $_"
}

# -----------------------
# Fonctions core
# -----------------------
function Get-LocalSystemInfo {
    # Return hashtable {ComputerName, Model, Manufacturer, BIOSVersion}
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $prod = Get-CimInstance -ClassName Win32_ComputerSystemProduct
    $bios = Get-CimInstance -ClassName Win32_BIOS
    return @{
        ComputerName = $env:COMPUTERNAME
        Manufacturer = ($cs.Manufacturer).Trim()
        Model = ($prod.Name).Trim()
        BIOSVersion = ($bios.SMBIOSBIOSVersion).Trim()
    }
}

function Get-RemoteSystemInfo {
    param($ComputerName, $Session)
    Invoke-Command -Session $Session -ScriptBlock {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem
        $prod = Get-CimInstance -ClassName Win32_ComputerSystemProduct
        $bios = Get-CimInstance -ClassName Win32_BIOS
        @{
            ComputerName = $env:COMPUTERNAME
            Manufacturer = ($cs.Manufacturer).Trim()
            Model = ($prod.Name).Trim()
            BIOSVersion = ($bios.SMBIOSBIOSVersion).Trim()
        }
    }
}

function Find-FirmwareForModel {
    param($modelName)
    # Retourne l'entrée du mapping la plus pertinente
    foreach ($m in $mapping) {
        if ($modelName -match $m.ModelPattern) { return $m }
    }
    return $null
}

function Validate-FirmwareFile {
    param($firmwarePath, $expectedHash)
    if (-not (Test-Path $firmwarePath)) {
        return @{Ok=$false; Reason="MissingFile"}
    }
    # Vérifier signature Authenticode si exe / msi
    $sig = Get-AuthenticodeSignature -FilePath $firmwarePath -ErrorAction SilentlyContinue
    if ($sig -ne $null) {
        if ($sig.Status -eq 'Valid') {
            return @{Ok=$true; Reason="Signed"}
        } else {
            return @{Ok=$false; Reason="BadSignature:$($sig.Status)"}
        }
    } else {
        # Pas de signature détectée
        if ($expectedHash) {
            # vérifier hash s'il est fourni
            $h = (Get-FileHash -Algorithm SHA256 -Path $firmwarePath).Hash
            if ("SHA256:$h" -eq $expectedHash) {
                return @{Ok=$true; Reason="HashVerified"}
            } else {
                return @{Ok=$false; Reason="HashMismatch"}
            }
        }
        return @{Ok=$false; Reason="Unsigned"}
    }
}

function Execute-FirmwareUpdate {
    param(
        [string]$Computer,
        [string]$FirmwarePath,
        [bool]$Perform,
        [PSCredential]$Credential = $null,
        [bool]$IsRemote = $false,
        [System.Management.Automation.Runspaces.PSSession]$Session = $null
    )

    if ($WhatIf -or -not $Perform) {
        Log "WHATIF: would update BIOS on $Computer using $FirmwarePath"
        return @{Success=$true; ExitCode=0; Output="WHATIF mode; not executed."}
    }

    # If local execution and HPCMSL available, prefer its cmdlets
    if (-not $IsRemote) {
        $hpOk = Ensure-HPModule -InstallIfMissing:$false
        if ($hpOk) {
            try {
                Log "Using HPCMSL cmdlets to apply $FirmwarePath locally."
                # Example: Update-HPBIOS -Path <softpaq> -Silent -LogPath <..>
                # Note: la signature exacte de Update-HPBIOS peut varier : tester en labo
                $logLocal = Join-Path -Path $env:TEMP -ChildPath "HPBIOSUpdate_$($Computer)_$(Get-Date -Format yyyyMMddHHmmss).log"
                $params = @{ Path = $FirmwarePath; Silent = $true; LogPath = $logLocal }
                $res = Update-HPBIOS @params  -ErrorAction Stop
                Log "HPCMSL Update-HPBIOS returned. See $logLocal"
                return @{Success=$true; ExitCode=0; Output=$res}
            } catch {
                Log "HPCMSL update failed: $_" "ERROR"
                return @{Success=$false; ExitCode=-1; Output=$_}
            }
        } else {
            Log "HPCMSL absent. Falling back to Start-Process for $FirmwarePath"
            try {
                $proc = Start-Process -FilePath $FirmwarePath -ArgumentList "/s" -Wait -PassThru -WindowStyle Hidden
                return @{Success = ($proc.ExitCode -eq 0); ExitCode = $proc.ExitCode; Output = "Local process exitcode $($proc.ExitCode)"}
            } catch {
                return @{Success=$false; ExitCode=-1; Output="Exception: $_"}
            }
        }
    } else {
        # Remote execution: importer HPCMSL dans la session distante si possible et appeler Update-HPBIOS depuis la cible.
        try {
            if (-not $Session) { throw "Session required for remote execution." }
            Log "Remote update on $Computer: ensuring HPCMSL on remote session..."
            $imported = Invoke-Command -Session $Session -ScriptBlock {
                param($InstallIfMissing)
                try {
                    if (-not (Get-Module -ListAvailable -Name HPCMSL)) {
                        if ($InstallIfMissing) {
                            Install-Module -Name HPCMSL -Scope AllUsers -Force -AllowClobber -ErrorAction Stop
                        } else { return $false }
                    }
                    Import-Module HPCMSL -ErrorAction Stop
                    return $true
                } catch { return $false }
            } -ArgumentList $false -ErrorAction Stop

            if ($imported -eq $true) {
                Log "HPCMSL présent sur $Computer. Copying firmware then calling Update-HPBIOS remotely..."
                $remoteTemp = "C:\Windows\Temp\$(Split-Path -Leaf $FirmwarePath)"
                Copy-Item -Path $FirmwarePath -Destination $remoteTemp -ToSession $Session -Force
                $r = Invoke-Command -Session $Session -ScriptBlock {
                    param($f)
                    try {
                        $log = "C:\Windows\Temp\HPBIOS_Update_$(Get-Date -Format yyyyMMddHHmmss).log"
                        # Signature exacte de la cmdlet: Update-HPBIOS -Path <file> -Silent -LogPath <log>
                        Update-HPBIOS -Path $f -Silent -LogPath $log -ErrorAction Stop
                        return @{Exit=0; Log=$log}
                    } catch { return @{Exit=1; Err=$_.Exception.Message} }
                } -ArgumentList $remoteTemp -ErrorAction Stop

                if ($r.Exit -eq 0) {
                    Log "Remote Update succeeded on $Computer. Remote log: $($r.Log)"
                    return @{Success=$true; ExitCode=0; Output=$r}
                } else {
                    Log "Remote Update failed on $Computer. Err: $($r.Err)" "ERROR"
                    return @{Success=$false; ExitCode=1; Output=$r}
                }
            } else {
                Log "HPCMSL not present remotely on $Computer and auto-install disabled -> fallback to copying and executing .exe"
                $remoteTemp = "C:\Windows\Temp\$(Split-Path -Leaf $FirmwarePath)"
                Copy-Item -Path $FirmwarePath -Destination $remoteTemp -ToSession $Session -Force
                $r = Invoke-Command -Session $Session -ScriptBlock { param($f) $p = Start-Process -FilePath $f -ArgumentList "/s" -Wait -PassThru; return $p.ExitCode } -ArgumentList $remoteTemp
                return @{Success = ($r -eq 0); ExitCode = $r; Output = "Remote process exitcode $r"}
            }
        } catch {
            Log "Remote execution exception on $Computer: $_" "ERROR"
            return @{Success=$false; ExitCode=-1; Output=$_}
        }
    }
}

# -----------------------
# Workflow principal
# -----------------------
$targetsResolved = @()
foreach ($t in $Targets) {
    if (Test-Path $t) {
        # fichier contenant liste d'hôtes
        $targetsResolved += Get-Content $t | Where-Object { $_ -and ($_ -ne "") } | ForEach-Object { $_.Trim() }
    } else {
        $targetsResolved += $t
    }
}
$targetsResolved = $targetsResolved | Sort-Object -Unique
Log "Targets resolved: $($targetsResolved -join ', ')"

# Parallel processing simple
$semaphore = [System.Threading.Semaphore]::new($ConcurrentSessions, $ConcurrentSessions)
$jobs = @()

foreach ($computer in $targetsResolved) {
    $null = $semaphore.WaitOne()
    $j = Start-Job -ArgumentList $computer -ScriptBlock {
        param($computer, $mapping, $FirmwareDir, $WhatIf, $ForceUnsigned, $LogPath)
        # Import necessary functions inside job (simpler to inline minimal checks)
        function LogLocal { param($m) Add-Content -Path $LogPath -Value ("$(Get-Date -Format s) [JOB] $computer $m") }
        try {
            if ($computer -ieq "localhost" -or $computer -ieq $env:COMPUTERNAME) {
                $cs = Get-CimInstance -ClassName Win32_ComputerSystem
                $prod = Get-CimInstance -ClassName Win32_ComputerSystemProduct
                $bios = Get-CimInstance -ClassName Win32_BIOS
                $info = @{
                    ComputerName = $env:COMPUTERNAME
                    Manufacturer = ($cs.Manufacturer).Trim()
                    Model = ($prod.Name).Trim()
                    BIOSVersion = ($bios.SMBIOSBIOSVersion).Trim()
                }
                LogLocal "Local detected: Model=$($info.Model) BIOS=$($info.BIOSVersion)"
                # Find mapping
                $match = $null
                foreach ($m in $mapping) {
                    if ($info.Model -match $m.ModelPattern) { $match = $m; break }
                }
                if (-not $match) { LogLocal "No mapping for model: $($info.Model). Skipping."; return }
                $firmwareFile = Join-Path -Path $FirmwareDir -ChildPath $match.FirmwareFileName
                LogLocal "Matched firmware $firmwareFile targetversion=$($match.TargetVersion)"
                $vCompare = [version]($info.BIOSVersion -replace '[^0-9\.]','0') 2>$null
                # Simplified version compare; adapt carefully in production
                $tversion = [version]($match.TargetVersion -replace '[^0-9\.]','0') 2>$null
                if ($vCompare -ge $tversion) { LogLocal "BIOS already at $($info.BIOSVersion) >= $($match.TargetVersion). Skipping."; return }
                # Validate firmware file
                if (-not (Test-Path $firmwareFile)) { LogLocal "Firmware file missing: $firmwareFile"; return }
                $sig = Get-AuthenticodeSignature -FilePath $firmwareFile -ErrorAction SilentlyContinue
                if ($sig -and $sig.Status -eq "Valid") {
                    LogLocal "Firmware signed: $($sig.SignerCertificate.Subject)"
                } else {
                    if (-not $ForceUnsigned) { LogLocal "Unsigned or invalid signature ($($sig.Status)). Use ForceUnsigned to override. Skipping."; return }
                    LogLocal "Warning: executing unsigned firmware because ForceUnsigned set."
                }
                # Execute (dry-run if whatif)
                if ($WhatIf) { LogLocal "WHATIF - would run $firmwareFile"; return }
                # Execute update
                $proc = Start-Process -FilePath $firmwareFile -ArgumentList "/s" -Wait -PassThru -WindowStyle Hidden
                LogLocal "Process exitcode: $($proc.ExitCode)"
                if ($proc.ExitCode -ne 0) { LogLocal "Update failed with code $($proc.ExitCode)"; return }
                LogLocal "Update completed successfully. Suggest reboot and verify BIOS."
                return
            } else {
                # Remote target: create session then perform similar actions
                $sess = New-PSSession -ComputerName $computer -ErrorAction Stop
                # reuse remote logic: collect info and act
                $remoteInfo = Invoke-Command -Session $sess -ScriptBlock {
                    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
                    $prod = Get-CimInstance -ClassName Win32_ComputerSystemProduct
                    $bios = Get-CimInstance -ClassName Win32_BIOS
                    @{ ComputerName = $env:COMPUTERNAME; Model = $prod.Name.Trim(); BIOSVersion = $bios.SMBIOSBIOSVersion.Trim() }
                }
                LogLocal "Remote $computer model $($remoteInfo.Model) bios $($remoteInfo.BIOSVersion)"
                $match = $null
                foreach ($m in $mapping) { if ($remoteInfo.Model -match $m.ModelPattern) { $match = $m; break } }
                if (-not $match) { LogLocal "No mapping for model: $($remoteInfo.Model). Closing session."; Remove-PSSession $sess; return }
                $firmwareFile = Join-Path -Path $FirmwareDir -ChildPath $match.FirmwareFileName
                if (-not (Test-Path $firmwareFile)) { LogLocal "Firmware file missing locally: $firmwareFile. Closing session."; Remove-PSSession $sess; return }
                $sig = Get-AuthenticodeSignature -FilePath $firmwareFile -ErrorAction SilentlyContinue
                if ($sig -and $sig.Status -eq "Valid") { LogLocal "Firmware signed." }
                elseif (-not $ForceUnsigned) { LogLocal "Unsigned firmware. Use ForceUnsigned to override. Closing session."; Remove-PSSession $sess; return }
                if ($WhatIf) { LogLocal "WHATIF - would copy and run firmware on $computer"; Remove-PSSession $sess; return }
                # copy and execute
                $remoteTemp = "C:\Windows\Temp\$(Split-Path -Leaf $firmwareFile)"
                Copy-Item -Path $firmwareFile -Destination $remoteTemp -ToSession $sess -Force
                $r = Invoke-Command -Session $sess -ScriptBlock { param($f) $p = Start-Process -FilePath $f -ArgumentList "/s" -Wait -PassThru; return $p.ExitCode } -ArgumentList $remoteTemp
                LogLocal "Remote exitcode $r"
                Remove-PSSession $sess
                return
            }
        } catch {
            LogLocal "Job exception: $_"
            return
        }
    } -ErrorAction Stop
    $jobs += $j
    Register-ObjectEvent -InputObject $j -EventName StateChanged -Action { } | Out-Null
    $semaphore.Release() | Out-Null
}

# Wait jobs
Log "Waiting jobs..."
Wait-Job -Job $jobs
foreach ($j in $jobs) {
    $res = Receive-Job -Job $j -ErrorAction SilentlyContinue
    Log "Job $($j.Id) state $($j.State) output: $res"
    Remove-Job $j -Force
}
Log "All jobs finished. Vérifier les logs pour détails : $LogPath"
