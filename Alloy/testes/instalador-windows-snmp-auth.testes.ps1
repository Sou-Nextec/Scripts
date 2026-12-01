<#
    Testes do instalador Windows: credenciais SNMP preservadas ao regerar a configuração (2.30.1).

    Bug corrigido: no -Atualizar (e no "Ver e alterar") o config.alloy era regerado sem ler o
    snmp-auth.yml. O bloco SNMP voltava ao formato config_file e os alvos v3 caíam com
    "Unknown auth" (Cartório Maria José, 30/11/2026).

    Parte 1: Get-SnmpAuthBlocksDoHost lê as credenciais instaladas (e devolve vazio sem arquivo).
    Parte 2: regras de código: Import-CurrentConfiguration e New-AlloyConfiguration recarregam as
             credenciais antes de escolher o formato do bloco SNMP.
    Parte 3: o serviço passa a ter início atrasado e reinício automático em falha.

    Uso: .\Alloy\testes\instalador-windows-snmp-auth.testes.ps1   (código de saída 1 se algum teste falhar)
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

function Get-Funcao([string]$nome) {
    $f = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $nome }, $true)
    if (-not $f) { throw "Função $nome não encontrada no instalador" }
    return $f
}

foreach ($nome in 'Get-SnmpAuthBlocksFromFile', 'Get-SnmpAuthBlocksDoHost', 'Get-SnmpAuthBlockName') {
    . ([scriptblock]::Create((Get-Funcao $nome).Extent.Text))
}

Write-Host 'Parte 1: leitura do snmp-auth.yml instalado'
$pasta = Join-Path ([System.IO.Path]::GetTempPath()) ("nextec-snmpauth-" + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $pasta | Out-Null
    $SnmpAuthFile = Join-Path $pasta 'snmp-auth.yml'

    Conferir 'sem arquivo devolve lista vazia' (@(Get-SnmpAuthBlocksDoHost).Count -eq 0)

    $conteudo = @(
        'auths:'
        '  nas01_v3:'
        '    version: 3'
        '    username: teste'
        '    security_level: authNoPriv'
        '    auth_protocol: MD5'
        '  idrac_servidor01_v3:'
        '    version: 3'
        '    username: teste2'
        '    security_level: authPriv'
    ) -join "`n"
    [IO.File]::WriteAllText($SnmpAuthFile, $conteudo + "`n", (New-Object Text.UTF8Encoding($false)))

    $blocos = @(Get-SnmpAuthBlocksDoHost)
    Conferir 'lê as duas credenciais' ($blocos.Count -eq 2) "($($blocos.Count))"
    $nomes = @($blocos | ForEach-Object { Get-SnmpAuthBlockName -Block $_ })
    Conferir 'mantém os nomes das auths' (($nomes -join ',') -eq 'nas01_v3,idrac_servidor01_v3') ($nomes -join ',')
    Conferir 'mantém as linhas de cada bloco' ($blocos[0] -match 'auth_protocol: MD5')
}
finally {
    Remove-Item -LiteralPath $pasta -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host 'Parte 2: regerar a configuração não perde as credenciais'
$importar = (Get-Funcao 'Import-CurrentConfiguration').Extent.Text
Conferir 'Import-CurrentConfiguration recarrega o snmp-auth.yml' ($importar -match '\$script:SnmpAuthBlocks\s*=\s*@\(Get-SnmpAuthBlocksDoHost\)')

$gerar = (Get-Funcao 'New-AlloyConfiguration').Extent.Text
$posRecarga = $gerar.IndexOf('Get-SnmpAuthBlocksDoHost')
$posEscolha = $gerar.IndexOf('$useSplitSnmpConfig =')
Conferir 'New-AlloyConfiguration recarrega antes de escolher o formato' (($posRecarga -ge 0) -and ($posEscolha -gt $posRecarga))
Conferir 'formato separado continua usando local.file snmp_auth' ($gerar -match 'local\.file "snmp_auth"')

Write-Host 'Parte 3: serviço com início atrasado e reinício em falha'
$recuperacao = (Get-Funcao 'Set-AlloyServiceRecovery').Extent.Text
Conferir 'início automático atrasado' ($recuperacao -match 'delayed-auto')
Conferir 'reinício automático em falha' ($recuperacao -match 'restart/60000')
$reiniciar = (Get-Funcao 'Restart-AlloyService').Extent.Text
Conferir 'Restart-AlloyService aplica a recuperação' ($reiniciar -match 'Set-AlloyServiceRecovery')

if ($script:falhas -gt 0) {
    Write-Host "$script:falhas teste(s) falharam."
    exit 1
}
Write-Host 'Todos os testes passaram.'
exit 0
