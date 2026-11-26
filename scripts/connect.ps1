# connect.ps1 - acessa um computador que esta rodando serve.ps1.
#
#   irm "https://SEU-RELAY/connect.ps1?id=casa" | iex
#   & ([scriptblock]::Create((irm https://SEU-RELAY/connect.ps1))) -Id casa [-User NOME] [-LocalPort 2222] [-NoSsh]
#
# Abre uma porta local (padrao 2222) que leva ao computador remoto e ja abre o ssh.
# O usuario e a chave de acesso temporaria vem do proprio computador remoto (pelo relay),
# entao normalmente nao e preciso senha. A chave fica em ~/.ssh/ssh-tunnel-<id>.
# As chaves do host tambem vem pelo relay e ficam em ~/.ssh/ssh-tunnel-known_hosts (separado
# do known_hosts normal), entao o ssh nao pergunta "yes/no" nem acusa "chave mudou".
# Use -NoSsh para so deixar a porta aberta (ex.: para scp, VS Code Remote-SSH, etc).
& {
    param(
        [string]$Id = $env:TUNNEL_ID,
        [string]$Secret = $env:TUNNEL_SECRET,
        [string]$Relay = $env:TUNNEL_RELAY,
        [string]$User = $env:TUNNEL_USER,
        [int]$LocalPort = 0,
        [switch]$NoSsh
    )

    $ErrorActionPreference = 'Stop'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    # valores preenchidos pelo relay ao servir o script
    $defRelay = '__RELAY_URL__'
    $defId = '__DEFAULT_ID__'
    $defUser = '__DEFAULT_USER__'
    $defPort = '__DEFAULT_PORT__'

    if (-not $Relay) {
        if ($defRelay -notlike '__*') { $Relay = $defRelay } else { throw 'Informe -Relay https://seu-relay' }
    }
    if (-not $Id -and $defId -and $defId -notlike '__*') { $Id = $defId }
    if (-not $Id) { $Id = Read-Host 'Id do computador que voce quer acessar' }
    if (-not $LocalPort) { if ($defPort -match '^\d+$') { $LocalPort = [int]$defPort } else { $LocalPort = 2222 } }
    if (-not $User -and $defUser -and $defUser -notlike '__*') { $User = $defUser }
    if (-not $Secret) {
        $s = Read-Host 'Secret do relay' -AsSecureString
        $Secret = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
    }
    $hasSsh = [bool](Get-Command ssh -ErrorAction SilentlyContinue)
    if (-not $NoSsh -and -not $hasSsh) {
        Write-Warning 'Cliente ssh nao encontrado; abrindo apenas a porta local.'
        $NoSsh = $true
    }
    $Relay = $Relay.TrimEnd('/')
    $wsUrl = ($Relay -replace '^http', 'ws') + '/ws'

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

    function Show-TunnelLogs {
        $line = $null
        while ([SshTunnel.Tunnel]::Logs.TryDequeue([ref]$line)) { Write-Host $line }
    }

    # Grava a chave privada com acesso so para o usuario atual (o ssh recusa chaves "abertas").
    function Save-AccessKey([string]$key) {
        $dir = Join-Path $HOME '.ssh'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $file = Join-Path $dir "ssh-tunnel-$Id"
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
        $key = $key -replace "`r", ''
        if (-not $key.EndsWith("`n")) { $key += "`n" }
        [IO.File]::WriteAllText($file, $key, (New-Object Text.ASCIIEncoding))
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        icacls $file /inheritance:r /grant:r "*${sid}:F" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls falhou ($LASTEXITCODE)" }
        return $file
    }

    # Troca as chaves do host deste id no known_hosts do tunel (as dos outros ids ficam).
    function Save-HostKeys([string]$keys) {
        $dir = Join-Path $HOME '.ssh'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $file = Join-Path $dir 'ssh-tunnel-known_hosts'
        $lines = @()
        if (Test-Path -LiteralPath $file) {
            $lines = @([IO.File]::ReadAllLines($file) | Where-Object { $_ -and -not $_.StartsWith("$Id ") })
        }
        foreach ($k in ($keys -split "`n")) { if ($k.Trim()) { $lines += "$Id $($k.Trim())" } }
        [IO.File]::WriteAllText($file, (($lines -join "`n") + "`n"), (New-Object Text.ASCIIEncoding))
    }

    $task = [SshTunnel.Tunnel]::Connect($wsUrl, $Id, $Secret, $LocalPort)
    try {
        Show-TunnelLogs

        # usuario, chave e chaves do host publicados pelo computador remoto
        $keyFile = $null
        $knownHosts = $false
        try {
            $info = [SshTunnel.Tunnel]::GetInfo($wsUrl, $Id, $Secret)
            if (-not $User) { $User = $info[0] }
            if ($info[1]) {
                try { $keyFile = Save-AccessKey $info[1] }
                catch { Write-Warning "Nao foi possivel salvar a chave de acesso ($($_.Exception.Message)); o ssh vai pedir senha." }
            }
            elseif ($info[0]) { Write-Host "'$Id' nao publicou chave de acesso: o ssh vai pedir a senha do Windows." }
            if ($info.Count -gt 2 -and $info[2]) {
                try { Save-HostKeys $info[2]; $knownHosts = $true }
                catch { Write-Warning "Nao foi possivel salvar a chave do host ($($_.Exception.Message))." }
            }
        }
        catch {
            $m = $_.Exception.GetBaseException().Message
            Write-Warning $m
            if ($m -match 'secret invalido|nenhum computador online|id invalido') { return }
        }

        $u = if ($User) { $User } else { 'USUARIO' }
        $keyArgs = @()
        $keyText = ''
        if ($knownHosts) {
            # ~ evita problemas com espacos no caminho; o ssh do Windows expande para a pasta do usuario
            $keyArgs += @('-o', 'UserKnownHostsFile=~/.ssh/ssh-tunnel-known_hosts', '-o', 'StrictHostKeyChecking=yes')
            $keyText += ' -o UserKnownHostsFile=~/.ssh/ssh-tunnel-known_hosts'
        }
        if ($keyFile) {
            $keyArgs += @('-i', $keyFile, '-o', 'IdentitiesOnly=yes')
            $keyText += " -i `"$keyFile`""
        }

        if (-not $NoSsh) {
            if (-not $User) { $User = Read-Host 'Usuario no computador remoto' }
            Write-Host "Abrindo ssh $User@$Id ..." -ForegroundColor Cyan
            # HostKeyAlias: guarda a chave do host pelo id, nao por 127.0.0.1:porta
            & ssh -o "HostKeyAlias=$Id" @keyArgs -p $LocalPort "$User@127.0.0.1"
        }
        else {
            Write-Host ''
            Write-Host '  Porta local pronta. Em outro terminal:'
            Write-Host "    ssh -o HostKeyAlias=$Id$keyText -p $LocalPort $u@127.0.0.1" -ForegroundColor Cyan
            Write-Host ''
            Write-Host '  Ctrl+C para encerrar.'
            Write-Host ''
            while (-not $task.IsCompleted) {
                Show-TunnelLogs
                Start-Sleep -Milliseconds 300
            }
        }
    }
    finally {
        [SshTunnel.Tunnel]::Stop()
        Start-Sleep -Milliseconds 300
        Show-TunnelLogs
    }
} @args
