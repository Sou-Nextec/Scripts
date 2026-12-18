<#
    Testes do instalador Windows: leitura SNMP de NAS (perfil "lento" e timeout de 110s, 2.34.0).

    Causa: o QNAP da DTV levou de 27 s a 53 s por leitura (dez/2026) com o volume cheio e snapshots
    montados. Com scrape_timeout de 60s, qualquer oscilação perdia a leitura inteira e o painel mostrava
    "NAS sem resposta". O ajuste feito só no config.alloy do cliente era sobrescrito quando o instalador
    regerava o arquivo, então o perfil agora sai do tipo do alvo ("storage") dentro do instalador.

    Parte 1: Test-SnmpAlvoLento escolhe só alvos do tipo storage.
    Parte 2: regras de código: o perfil é declarado uma vez, o alvo lento o referencia e o scrape SNMP
             usa 110s de timeout e 120s de intervalo.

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

if ($script:falhas -gt 0) { Write-Host "`n$($script:falhas) teste(s) falharam."; exit 1 }
Write-Host "`nTodos os testes passaram."
exit 0
