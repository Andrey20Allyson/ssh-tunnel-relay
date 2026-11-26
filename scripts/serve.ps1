# serve.ps1 - deixa ESTE computador acessivel por SSH pelo relay.
#
#   irm "https://SEU-RELAY/serve.ps1?id=casa" | iex
#   & ([scriptblock]::Create((irm https://SEU-RELAY/serve.ps1))) -Id casa [-Shell cmd.exe]
#   & ([scriptblock]::Create((irm https://SEU-RELAY/serve.ps1))) -Id casa -SystemSshd [-NoKey]
#   & ([scriptblock]::Create((irm https://SEU-RELAY/serve.ps1))) -Id casa -TargetPort 3389
#
# O secret e pedido na tela, ou lido de $env:TUNNEL_SECRET.
#
# Padrao: servidor SSH embutido (SshServer.cs), rodando como este usuario, sem instalar nada
# e sem pedir administrador. Uma chave de acesso temporaria e criada a cada execucao e
# entregue pelo relay a quem conectar com o secret, entao o ssh entra sem senha.
#
# -SystemSshd: usa o sshd do Windows (OpenSSH Server) em 127.0.0.1:22. Enquanto o comando roda:
#   - o sshd e instalado/ligado se preciso (e desligado no fim, se foi ligado aqui);
#   - a chave temporaria e autorizada no sshd e removida no fim.
#     Use -NoKey para exigir a senha/chave do Windows.
#
# -TargetHost/-TargetPort (diferente de 127.0.0.1:22): repassa outro servico TCP, sem SSH.
& {
    param(
        [string]$Id = $env:TUNNEL_ID,
        [string]$Secret = $env:TUNNEL_SECRET,
        [string]$Relay = $env:TUNNEL_RELAY,
        [string]$TargetHost = '127.0.0.1',
        [int]$TargetPort = 22,
        [string]$Shell = 'powershell.exe',
        [switch]$SystemSshd,
        [switch]$NoKey
    )

    $ErrorActionPreference = 'Stop'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    # valores preenchidos pelo relay ao servir o script
    $defRelay = '__RELAY_URL__'
    $defId = '__DEFAULT_ID__'

    if (-not $Relay) {
        if ($defRelay -notlike '__*') { $Relay = $defRelay } else { throw 'Informe -Relay https://seu-relay' }
    }
    if (-not $Id) {
        if ($defId -and $defId -notlike '__*') { $Id = $defId } else { $Id = $env:COMPUTERNAME.ToLower() }
    }
    if (-not $Secret) {
        $s = Read-Host 'Secret do relay' -AsSecureString
        $Secret = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
    }
    $Relay = $Relay.TrimEnd('/')
    $wsUrl = ($Relay -replace '^http', 'ws') + '/ws'

    $localSsh = $TargetPort -eq 22 -and $TargetHost -in @('127.0.0.1', 'localhost')
    $embedded = $localSsh -and -not $SystemSshd
    if ($embedded -and $NoKey) { Write-Warning '-NoKey so vale com -SystemSshd (o ssh embutido so aceita a chave de acesso).' }
    # usuario como o sshd do Windows espera: local -> "nome"; dominio -> "DOMINIO\nome"
    $sshUser = if ($env:USERDOMAIN -and $env:USERDOMAIN -ne $env:COMPUTERNAME) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME }

    # ---- chave de acesso temporaria (modo -SystemSshd)
    # Gera um par de chaves so para esta execucao. A publica e autorizada no sshd (aceita
    # apenas vindo de 127.0.0.1, ou seja, pelo tunel); a privada vai para o relay, que a
    # entrega a quem conectar com o secret.
    function New-AccessKey([string]$tag) {
        if (-not (Get-Command ssh-keygen -ErrorAction SilentlyContinue)) {
            Write-Warning 'ssh-keygen nao encontrado: o acesso vai pedir a senha do Windows.'
            return $null
        }
        $file = Join-Path $env:TEMP "ssh-tunnel-$tag"
        $comment = "ssh-tunnel-serve-$PID-$tag"
        # string unica em -ArgumentList: o -N "" (sem senha) chega igual no PowerShell 5.1 e 7
        $p = Start-Process ssh-keygen -NoNewWindow -Wait -PassThru `
            -ArgumentList "-q -t ed25519 -N `"`" -C $comment -f `"$file`""
        try {
            if ($p.ExitCode -ne 0 -or -not (Test-Path -LiteralPath "$file.pub")) { throw "ssh-keygen saiu com codigo $($p.ExitCode)" }
            return @{
                Private = [IO.File]::ReadAllText($file)
                Line    = 'from="127.0.0.1,::1" ' + ([IO.File]::ReadAllText("$file.pub").Trim())
            }
        }
        catch {
            Write-Warning "Nao foi possivel gerar a chave de acesso ($($_.Exception.Message)): o acesso vai pedir a senha do Windows."
            return $null
        }
        finally {
            Remove-Item -LiteralPath $file, "$file.pub" -Force -ErrorAction SilentlyContinue
        }
    }

    # ---- processo auxiliar (modo -SystemSshd)
    # Um PowerShell oculto (elevado se precisar: um pedido do UAC) que:
    #   1. instala/liga o sshd, se pedido;
    #   2. autoriza a chave temporaria;
    #   3. vigia este comando e, quando ele terminar (Ctrl+C ou janela fechada), remove a
    #      chave e desliga o sshd (se foi ligado aqui).
    # Ele sobrevive ao fechamento desta janela, por isso a limpeza acontece mesmo assim.
    function Start-ServeHelper([bool]$startSshd, [string]$keyLine, [string]$keyFile, [bool]$adminKeyFile, [string]$tag) {
        $log = Join-Path $env:TEMP "ssh-tunnel-helper-$tag.log"
        $evName = "Local\ssh-tunnel-serve-$tag"
        $state.StopEvent = New-Object Threading.EventWaitHandle($false, [Threading.EventResetMode]::ManualReset, $evName)

        $helper = @'
$log = '{{LOG}}'
$startSshd = {{START}}
$keyLine = '{{KEYLINE}}'
$keyFile = '{{KEYFILE}}'
$adminKeyFile = {{ADMINFILE}}
$ownerPid = {{PID}}
function Write-HelperLog([string]$m) { try { Add-Content -LiteralPath $log -Value $m -Encoding UTF8 } catch {} }
$ev = $null
try { $ev = [Threading.EventWaitHandle]::OpenExisting('{{EVENT}}') } catch {}

# reescreve o arquivo de chaves sem as linhas desta execucao nem de execucoes que ja terminaram
function Update-Keys([string]$add) {
    $lines = @()
    if (Test-Path -LiteralPath $keyFile) { $lines = @([IO.File]::ReadAllLines($keyFile)) }
    $keep = @($lines | Where-Object {
        if ($_ -match 'ssh-tunnel-serve-(\d+)-(\w+)\s*$') {
            $Matches[2] -ne '{{TAG}}' -and [bool](Get-Process -Id ([int]$Matches[1]) -ErrorAction SilentlyContinue)
        } else { $true }
    })
    if ($add) { $keep += $add }
    $isNew = -not (Test-Path -LiteralPath $keyFile)
    if ($isNew -and -not $add) { return }
    if ($isNew) { New-Item -ItemType Directory -Force -Path (Split-Path $keyFile) | Out-Null }
    [IO.File]::WriteAllLines($keyFile, [string[]]$keep)
    if ($isNew -and $adminKeyFile) {
        # o sshd so aceita este arquivo se apenas Administradores e SYSTEM tiverem acesso
        icacls $keyFile /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
    }
}

if ($startSshd) {
    try {
        $ErrorActionPreference = 'Stop'
        $svc = Get-Service sshd -ErrorAction SilentlyContinue
        if (-not $svc) {
            Write-HelperLog 'Instalando o OpenSSH Server (pode levar alguns minutos)...'
            $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
            if (-not $cap) { throw 'OpenSSH Server nao disponivel nesta versao do Windows' }
            Add-WindowsCapability -Online -Name $cap.Name | Out-Null
            $svc = Get-Service sshd
        }
        if ($svc.StartType -eq 'Disabled') { Set-Service sshd -StartupType Manual }
        Start-Service sshd
        Write-HelperLog 'SSHD'
    }
    catch { Write-HelperLog ('ERRO: ' + $_.Exception.Message); exit 1 }
}
if ($keyLine) {
    try { Update-Keys $keyLine; Write-HelperLog 'KEY' }
    catch { Write-HelperLog ('AVISO: nao foi possivel autorizar a chave de acesso: ' + $_.Exception.Message) }
}
Write-HelperLog 'OK'

# vigia o comando serve (evento sinalizado ou processo fechado)
while ($true) {
    if ($ev) { if ($ev.WaitOne(1000)) { break } } else { Start-Sleep -Seconds 1 }
    if (-not (Get-Process -Id $ownerPid -ErrorAction SilentlyContinue)) { break }
}
if ($keyLine) { try { Update-Keys $null } catch {} }
if ($startSshd) { Stop-Service sshd -Force -ErrorAction SilentlyContinue }
'@
        $vars = [ordered]@{
            '{{LOG}}'       = $log.Replace("'", "''")
            '{{KEYLINE}}'   = $keyLine.Replace("'", "''")
            '{{KEYFILE}}'   = $keyFile.Replace("'", "''")
            '{{EVENT}}'     = $evName
            '{{TAG}}'       = $tag
            '{{PID}}'       = "$PID"
            '{{START}}'     = "`$$startSshd"
            '{{ADMINFILE}}' = "`$$adminKeyFile"
        }
        foreach ($k in $vars.Keys) { $helper = $helper.Replace($k, $vars[$k]) }
        $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($helper))

        $elevate = $startSshd -or $adminKeyFile
        $startArgs = @{
            FilePath     = 'powershell.exe'
            ArgumentList = @('-NoProfile', '-EncodedCommand', $enc)
            WindowStyle  = 'Hidden'
            PassThru     = $true
        }
        if ($elevate) {
            $why = @()
            if ($startSshd) { $why += 'ligar o servidor SSH' }
            if ($keyLine) { $why += 'autorizar a chave de acesso' }
            Write-Host "O Windows vai pedir permissao de administrador para $($why -join ' e ')."
            $startArgs.Verb = 'RunAs'
        }
        try { $proc = Start-Process @startArgs }
        catch {
            Write-Warning 'Permissao negada: o sshd/chave de acesso nao foram configurados.'
            return
        }

        $shown = 0
        $deadline = (Get-Date).AddMinutes(15)
        while ($true) {
            $lines = @(Get-Content -LiteralPath $log -ErrorAction SilentlyContinue)
            for (; $shown -lt $lines.Count; $shown++) {
                $l = $lines[$shown]
                if ($l -match '^(ERRO|AVISO): (.*)') { Write-Warning $Matches[2] }
                elseif ($l -notin @('OK', 'SSHD', 'KEY')) { Write-Host $l }
            }
            if ($lines -contains 'OK') {
                $state.SshdStarted = $lines -contains 'SSHD'
                $state.KeyOk = $lines -contains 'KEY'
                Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue
                if ($state.SshdStarted) { Write-Host 'sshd ligado (sera desligado quando este comando terminar).' -ForegroundColor Green }
                return
            }
            if ($proc.HasExited -or (Get-Date) -gt $deadline) {
                if (-not ($lines -match '^ERRO:')) { Write-Warning 'O processo auxiliar nao terminou a configuracao.' }
                return
            }
            Start-Sleep -Milliseconds 500
        }
    }

    # ---- nucleo do tunel (C#)
    if (-not ('SshTunnel.Tunnel' -as [type])) {
        $cs = @'
__TUNNEL_CS__
'@
        if ($cs.Trim() -eq ('__TUNNEL' + '_CS__')) { $cs = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'Tunnel.cs') }
        Add-Type -TypeDefinition $cs -IgnoreWarnings
    }
    if ([SshTunnel.Tunnel].GetMethod('Serve').GetParameters().Count -lt 9) {
        throw 'Esta janela tem uma versao antiga do tunel carregada. Abra uma nova janela do PowerShell e rode o comando de novo.'
    }
    if ($embedded -and -not ('SshTunnel.SshServer' -as [type])) {
        $cs = @'
__SSHD_CS__
'@
        if ($cs.Trim() -eq ('__SSHD' + '_CS__')) { $cs = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'SshServer.cs') }
        Add-Type -TypeDefinition $cs -IgnoreWarnings
    }

    # Chaves publicas do sshd do Windows ("tipo base64" por linha), para quem conecta conferir o host.
    # Pergunta ao proprio sshd (ssh-keyscan): os arquivos .pub so podem ser lidos por administradores.
    function Get-SshdHostKeys {
        if (-not (Get-Command ssh-keyscan -ErrorAction SilentlyContinue)) { return '' }
        $lines = foreach ($l in @(& ssh-keyscan -T 5 -p $TargetPort $TargetHost 2>$null)) {
            $p = "$l".Trim() -split '\s+'
            if ($p.Count -ge 3 -and -not $p[0].StartsWith('#')) { "$($p[1]) $($p[2])" }
        }
        return (@($lines) -join "`n")
    }

    function Show-TunnelLogs {
        $line = $null
        while ([SshTunnel.Tunnel]::Logs.TryDequeue([ref]$line)) { Write-Host $line }
    }

    Write-Host ''
    Write-Host "  Relay   : $Relay"
    Write-Host "  Id      : $Id"
    if ($embedded) { Write-Host "  Destino : ssh embutido (usuario $sshUser, shell $Shell)" }
    elseif ($localSsh) { Write-Host "  Destino : sshd do Windows (${TargetHost}:$TargetPort)" }
    else { Write-Host "  Destino : ${TargetHost}:$TargetPort" }
    Write-Host ''
    $connectQuery = "id=$Id"
    Write-Host '  Para acessar a partir de outro computador:'
    Write-Host "    PowerShell : irm `"$Relay/connect.ps1?$connectQuery`" | iex" -ForegroundColor Cyan
    Write-Host "    cmd        : powershell -NoProfile -Command `"& ([scriptblock]::Create((irm '$Relay/connect.ps1?$connectQuery')))`"" -ForegroundColor Cyan
    Write-Host "    arquivo    : $Relay/connect.cmd?$connectQuery" -ForegroundColor Cyan
    Write-Host ''
    Write-Host '  Ctrl+C para encerrar.'
    Write-Host ''

    $state = @{ StopEvent = $null; SshdStarted = $false; KeyOk = $false }
    try {
        $key = $null
        $service = $null
        $hostKeys = ''
        if ($embedded) {
            $hostKeyFile = Join-Path $env:LOCALAPPDATA 'ssh-tunnel\host_rsa.xml'
            $sshd = New-Object SshTunnel.SshServer $hostKeyFile
            $sshd.SetShell($Shell)
            $key = @{ Private = $sshd.NewAccessKey() }
            $service = $sshd.Handler
            $hostKeys = $sshd.HostPublicKey
            Write-Host "Acesso sem senha liberado para '$sshUser' enquanto este comando rodar." -ForegroundColor Green
            Write-Host "Chave do host: $($sshd.Fingerprint)"
            Write-Host ''
        }
        elseif ($localSsh) {
            $tag = [guid]::NewGuid().ToString('N')
            $svc = Get-Service sshd -ErrorAction SilentlyContinue
            $needSshd = -not $svc -or $svc.Status -ne 'Running'
            if (-not $NoKey) { $key = New-AccessKey $tag }

            # o sshd padrao do Windows le as chaves de administradores de um arquivo proprio
            $isAdmin = [bool]((whoami /groups) -match 'S-1-5-32-544')
            $keyFile = Join-Path $HOME '.ssh\authorized_keys'
            if ($isAdmin) { $keyFile = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys' }

            if ($needSshd -or $key) {
                Start-ServeHelper $needSshd ($(if ($key) { $key.Line } else { '' })) $keyFile ($isAdmin -and [bool]$key) $tag
            }
            $hostKeys = Get-SshdHostKeys
            if ($key -and $state.KeyOk) {
                Write-Host "Acesso sem senha liberado para '$sshUser' enquanto este comando rodar." -ForegroundColor Green
            }
            else { $key = $null }
            Write-Host ''
        }

        $task = [SshTunnel.Tunnel]::Serve($wsUrl, $Id, $Secret, $TargetHost, $TargetPort,
            $sshUser, $(if ($key) { $key.Private } else { '' }), $hostKeys, $service)
        while (-not $task.IsCompleted) {
            Show-TunnelLogs
            Start-Sleep -Milliseconds 300
        }
    }
    finally {
        [SshTunnel.Tunnel]::Stop()
        Start-Sleep -Milliseconds 300
        Show-TunnelLogs
        Write-Host 'Tunel encerrado.'
        if ($state.StopEvent) {
            # avisa o processo auxiliar para remover a chave e desligar o sshd
            [void]$state.StopEvent.Set()
            $state.StopEvent.Dispose()
            if ($state.KeyOk) { Write-Host 'Chave de acesso removida.' }
            if ($state.SshdStarted) { Write-Host 'Desligando o sshd.' }
        }
    }
} @args
