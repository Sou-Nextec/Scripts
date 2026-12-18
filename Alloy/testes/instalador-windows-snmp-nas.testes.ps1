<#
    Testes do instalador Windows: leitura SNMP de NAS (perfil "lento" e timeout de 110s, 2.34.0).

    Causa: o QNAP da DTV levou de 27 s a 53 s por leitura (dez/2026) com o volume cheio e snapshots
    montados. Com scrape_timeout de 60s, qualquer oscilação perdia a leitura inteira e o painel mostrava
    "NAS sem resposta". O ajuste feito só no config.alloy do cliente era sobrescrito quando o instalador
    regerava o arquivo, então o perfil agora sai do tipo do alvo ("storage") dentro do instalador.

    Parte 1: Test-SnmpAlvoLento escolhe só alvos do tipo storage.
    Parte 2: regras de código: o perfil é declarado uma vez, o alvo lento o referencia e o scrape SNMP
             usa 110s de timeout e 120s de intervalo.
    Parte 3: New-AlloyConfiguration roda inteira e o config.alloy gerado é conferido (NAS com firewall, só
             firewall, dois NAS, e a releitura do tipo storage que o -Atualizar faz).

    Uso: .\Alloy\testes\instalador-windows-snmp-nas.testes.ps1   (código de saída 1 se algum teste falhar)
#>
$ErrorActionPreference = 'Stop'
$script:falhas = 0
$arquivo = (Resolve-Path (Join-Path $PSScriptRoot '..\install-nextec-monitoring-windows-v2.ps1')).Path

function Conferir([string]$nome, [bool]$passou, [string]$detalhe = '') {
    if ($passou) {
        Write-Host "  ok    $nome"
    } else {
        $script:falhas++
        Write-Host "::error file=Alloy/install-nextec-monitoring-windows-v2.ps1::$nome $detalhe"
        Write-Host "  FALHA $nome $detalhe"
    }
}

$tokens = $null
$errosSintaxe = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($arquivo, [ref]$tokens, [ref]$errosSintaxe)
if ($errosSintaxe) { throw "install-nextec-monitoring-windows-v2.ps1 tem erro de sintaxe: $($errosSintaxe[0].Message)" }

$funcao = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-SnmpAlvoLento' }, $true)
if (-not $funcao) { throw 'Função Test-SnmpAlvoLento não encontrada no instalador' }
. ([scriptblock]::Create($funcao.Extent.Text))

Write-Host 'Parte 1: quais alvos usam o perfil lento'
Conferir 'NAS (storage) usa o perfil lento' (Test-SnmpAlvoLento -Target ([pscustomobject]@{ Type = 'storage' }))
Conferir 'firewall não usa' (-not (Test-SnmpAlvoLento -Target ([pscustomobject]@{ Type = 'firewall' })))
Conferir 'switch não usa' (-not (Test-SnmpAlvoLento -Target ([pscustomobject]@{ Type = 'switch' })))
Conferir 'tipo vazio não usa' (-not (Test-SnmpAlvoLento -Target ([pscustomobject]@{ Type = '' })))
Conferir 'sem tipo não usa' (-not (Test-SnmpAlvoLento -Target ([pscustomobject]@{ Name = 'x' })))

Write-Host 'Parte 2: regras de código do gerador'
$texto = [System.IO.File]::ReadAllText($arquivo)
$gerador = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-AlloyConfiguration' }, $true).Extent.Text

Conferir 'perfil walk_param "lento" declarado uma vez' (([regex]::Matches($gerador, [regex]::Escape("'  walk_param ""lento"" {'"))).Count -eq 1)
Conferir 'perfil com timeout de 30s' ($gerador.Contains("'    timeout = ""30s""'"))
Conferir 'perfil com 1 tentativa' ($gerador.Contains("'    retries = 1'"))
Conferir 'alvo lento referencia o perfil' ($gerador.Contains("'    walk_params = ""lento""'"))
Conferir 'o perfil só é declarado se houver alvo lento' ($gerador -match 'Where-Object \{ Test-SnmpAlvoLento -Target \$_ \}')
Conferir 'scrape SNMP com timeout de 110s' ($gerador.Contains("'  scrape_timeout  = ""110s""'"))
Conferir 'scrape SNMP mantém intervalo de 120s' ($gerador.Contains("'  scrape_interval = ""120s""'"))

$bloco = [regex]::Match($gerador, '(?s)prometheus\.scrape "snmp" \{.*?"110s"').Value
Conferir 'o timeout de 60s não volta no scrape SNMP' ($bloco -notmatch '"60s"')

Write-Host 'Parte 3: New-AlloyConfiguration inteira, com NAS e firewall'
# Roda o gerador de verdade e confere o config.alloy (o regex da Parte 2 não pega erro de ordem ou de bloco).
foreach ($nome in 'ConvertTo-AlloyEscapedString', 'Get-AlloyLabelValue', 'New-AlloyConfiguration') {
    $def = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $nome }, $true)
    if (-not $def) { throw "Função $nome não encontrada no instalador" }
    . ([scriptblock]::Create($def.Extent.Text))
}

# O que mexe no servidor ou depende dele é trocado por função sem efeito; o resto é o código do instalador.
function Definir-Stub([string]$nome, $retorno = $null) {
    $bloco = { param([Parameter(ValueFromRemainingArguments = $true)]$Ignorado) $null = $Ignorado; return $retorno }.GetNewClosure()
    Set-Item -Path "function:global:$nome" -Value $bloco
}
foreach ($nome in 'Write-Step', 'Write-Ok', 'Write-Warn', 'Add-NextecSyslogConfig', 'Add-AlloyRelabelRule') { Definir-Stub $nome }
Definir-Stub 'Get-NextecServicosExtrasEfetivos' @()
Definir-Stub 'Get-NextecIdracServidor' $null
Definir-Stub 'Get-SnmpAuthBlocksDoHost' @()
Definir-Stub 'Test-NextecColetaNecessaria' $false
Definir-Stub 'Test-NextecSyslogAtivo' $false

$pastaConfig = Join-Path ([IO.Path]::GetTempPath()) ('nx-snmpnas-' + [guid]::NewGuid().ToString('N'))
$AlloyDir = $pastaConfig
$StorageDir = Join-Path $pastaConfig 'data'
$TextfileInputsDir = Join-Path $pastaConfig 'textfile'
$ConfigFile = Join-Path $pastaConfig 'config.alloy'
$SnmpFile = Join-Path $pastaConfig 'snmp.yml'
$SnmpAuthFile = Join-Path $pastaConfig 'snmp-auth.yml'
$InstallerVersion = 'teste'
$script:Cliente = 'dtv'; $script:HostLabel = 'coletor'; $script:TipoLabel = 'servidor'
$script:Ambiente = 'producao'; $script:Criticidade = 'alto'; $script:Local = 'matriz'
$script:RemoteWriteUrl = 'https://noc.exemplo.invalid/api/v1/write'; $script:LokiUrl = 'https://noc.exemplo.invalid/loki/api/v1/push'
$script:MonitorHost = $false
$script:EnableLogsResolved = $false; $script:EnableSecurityLogsResolved = $false; $script:EnableColetaResolved = $false
$script:EnableFirewallLogsResolved = $false; $script:EnableBlackboxResolved = $false; $script:EnableSnmpResolved = $true
$script:BlackboxTargets = @(); $script:CustomExporters = @(); $script:SelectedHostFeatureKeys = @()
$script:SnmpAuthBlocks = @()
$script:ConfigChanged = $false

function Novo-Alvo([string]$nome, [string]$tipo, [string]$os) {
    return [pscustomobject]@{ Name = $nome; Address = '192.168.1.10'; Module = 'qnap_v2c'; Auth = 'nas_v2c'; Type = $tipo; Os = $os }
}

function Gerar-Config($alvos) {
    $script:SnmpTargets = @($alvos)
    if (Test-Path -LiteralPath $ConfigFile) { Remove-Item -LiteralPath $ConfigFile -Force }
    $erro = $null
    try { New-AlloyConfiguration -Inventory ([pscustomobject]@{}) } catch { $erro = $_.Exception.Message }
    $conteudo = ''
    if (Test-Path -LiteralPath $ConfigFile) { $conteudo = [IO.File]::ReadAllText($ConfigFile) }
    return [pscustomobject]@{ Erro = $erro; Conteudo = $conteudo }
}

function Contar([string]$texto, [string]$padrao) { return [regex]::Matches($texto, $padrao).Count }

try {
    $nasFw = Gerar-Config @((Novo-Alvo 'nas_qnap' 'storage' 'linux'), (Novo-Alvo 'fw_pfsense' 'firewall' 'pfsense'))
    Conferir 'NAS e firewall: gera o config.alloy sem erro' ($null -eq $nasFw.Erro -and $nasFw.Conteudo.Length -gt 0) "erro: $($nasFw.Erro)"
    $c = $nasFw.Conteudo
    Conferir 'NAS e firewall: um bloco walk_param lento' ((Contar $c 'walk_param "lento" \{') -eq 1)
    Conferir 'NAS e firewall: perfil com timeout 30s e 1 tentativa' ($c -match '(?s)walk_param "lento" \{\s*timeout = "30s"\s*retries = 1\s*\}')
    Conferir 'NAS e firewall: perfil fica dentro do exporter SNMP, antes dos alvos' (
        $c.IndexOf('prometheus.exporter.snmp "network"') -ge 0 -and
        $c.IndexOf('walk_param "lento"') -gt $c.IndexOf('prometheus.exporter.snmp "network"') -and
        $c.IndexOf('walk_param "lento"') -lt $c.IndexOf('target "nas_qnap"'))
    Conferir 'NAS e firewall: só o NAS usa o perfil' ((Contar $c 'walk_params = "lento"') -eq 1 -and $c -match '(?s)target "nas_qnap" \{[^}]*walk_params = "lento"')
    Conferir 'NAS e firewall: o firewall não usa o perfil' (-not ($c -match '(?s)target "fw_pfsense" \{[^}]*walk_params'))
    Conferir 'NAS e firewall: scrape SNMP com 110s de timeout dentro de 120s de intervalo' ($c -match '(?s)prometheus\.scrape "snmp" \{[^}]*scrape_interval = "120s"\s*scrape_timeout  = "110s"')
    Conferir 'NAS e firewall: as chaves do config estão balanceadas' ((Contar $c '\{') -eq (Contar $c '\}'))

    # Leitura de volta (-Atualizar e "Ver e alterar"): o alvo do NAS precisa continuar com tipo storage,
    # senão o perfil lento some na regeração seguinte.
    $lidos = @()
    foreach ($m in [Regex]::Matches($c, '(?s)target\s+"([^"]+)"\s*\{(.*?)\n[ \t]*\}')) {
        $lidos += [pscustomobject]@{ Name = $m.Groups[1].Value; Type = Get-AlloyLabelValue -Section $m.Groups[2].Value -Name 'tipo' }
    }
    Conferir 'releitura do config mantém os dois alvos' ($lidos.Count -eq 2) "($($lidos.Count))"
    Conferir 'releitura do config mantém o tipo storage do NAS' ((@($lidos | Where-Object { $_.Name -eq 'nas_qnap' })[0].Type) -eq 'storage')

    $soFw = Gerar-Config @((Novo-Alvo 'fw_pfsense' 'firewall' 'pfsense'))
    Conferir 'só firewall: gera sem erro' ($null -eq $soFw.Erro -and $soFw.Conteudo.Length -gt 0) "erro: $($soFw.Erro)"
    Conferir 'só firewall: sem bloco walk_param nem walk_params' ((Contar $soFw.Conteudo 'walk_param') -eq 0)
    Conferir 'só firewall: timeout de 110s vale para todos' ($soFw.Conteudo.Contains('scrape_timeout  = "110s"'))

    $doisNas = Gerar-Config @((Novo-Alvo 'nas_a' 'storage' 'linux'), (Novo-Alvo 'nas_b' 'storage' 'linux'))
    Conferir 'dois NAS: perfil declarado uma vez' ((Contar $doisNas.Conteudo 'walk_param "lento" \{') -eq 1)
    Conferir 'dois NAS: os dois usam o perfil' ((Contar $doisNas.Conteudo 'walk_params = "lento"') -eq 2)
}
finally {
    Remove-Item -LiteralPath $pastaConfig -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:falhas -gt 0) { Write-Host "`n$($script:falhas) teste(s) falharam."; exit 1 }
Write-Host "`nTodos os testes passaram."
exit 0
