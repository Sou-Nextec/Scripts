#requires -version 5.1
<#
    Testes do instalador Windows: serviços extras por servidor (2.31.0).

    Parte 1: normalização da lista (vírgula, ponto e vírgula, espaços, repetição, nome inválido).
    Parte 2: nome do serviço no filtro, sem barra invertida, casando com o nome real.
    Parte 3: leitura do cabeçalho nextec:servicos_extras e ida e volta com o que é gravado.
    Parte 4: filtro de serviços completo com os extras.
    Parte 5: regras de código (parâmetro, cabeçalho, leitura, importação, -Silent, simulação, versão).

    Uso: .\Alloy\testes\instalador-windows-servicos-extras.testes.ps1      (código de saída 1 se algum teste falhar)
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

function Corpo-Funcao([string]$nome) {
    $f = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $nome }, $true)
    if (-not $f) { throw "Função $nome não encontrada no instalador" }
    return $f.Extent.Text
}

foreach ($funcao in 'ConvertTo-NextecServicosExtras', 'ConvertTo-NextecRegexServico', 'Get-ServicosExtrasDoConfig',
    'Get-NextecServicosExtrasEfetivos', 'Get-MonitoredServiceRegex') {
    . ([scriptblock]::Create((Corpo-Funcao $funcao)))
}

Write-Host 'Parte 1: normalização da lista'
$lista = @(ConvertTo-NextecServicosExtras -Valor @(' Selos , NFSe API Server;AhsayOBM', 'selos', '', 'MSSQL$SQL2017'))
Conferir 'separa por vírgula e ponto e vírgula, tira espaços' (($lista -join '|') -eq 'Selos|NFSe API Server|AhsayOBM|MSSQL$SQL2017') ($lista -join '|')
Conferir 'repetição sem diferenciar maiúsculas entra uma vez' (@($lista | Where-Object { $_ -ieq 'selos' }).Count -eq 1)
Conferir 'lista vazia devolve nada' (@(ConvertTo-NextecServicosExtras -Valor @('')).Count -eq 0)
Conferir 'nulo devolve nada' (@(ConvertTo-NextecServicosExtras -Valor $null).Count -eq 0)
$erro = $null
try { ConvertTo-NextecServicosExtras -Valor 'Engegraph*' | Out-Null } catch { $erro = $_.Exception.Message }
Conferir 'curinga interrompe com mensagem clara' ($erro -match 'Nome de serviço inválido' -and $erro -match 'Engegraph\*') $erro
$erro = $null
try { ConvertTo-NextecServicosExtras -Valor 'a"b' | Out-Null } catch { $erro = $_.Exception.Message }
Conferir 'aspas interrompem (não chegam ao .alloy)' ($null -ne $erro)
Conferir 'inválido ignorado só com -IgnorarInvalidos' ((@(ConvertTo-NextecServicosExtras -Valor 'Bom,Ru*im,Outro' -IgnorarInvalidos) -join '|') -eq 'Bom|Outro')

Write-Host 'Parte 2: nome do serviço no filtro'
$casos = [ordered]@{
    'MSSQL$SQL2017'                = 'MSSQL[$]SQL2017'
    'Cofre Digital Backup'         = 'Cofre[ ]Digital[ ]Backup'
    'Engegraph.CRC'                = 'Engegraph[.]CRC'
    'Ahsay-OBM_Service'            = 'Ahsay-OBM_Service'
}
foreach ($nome in $casos.Keys) {
    $padrao = ConvertTo-NextecRegexServico -Nome $nome
    Conferir "padrão de '$nome'" ($padrao -ceq $casos[$nome]) $padrao
    Conferir "sem barra invertida em '$nome'" (-not $padrao.Contains('\'))
    Conferir "'$nome' casa com o próprio padrão" ([regex]::IsMatch($nome, "(?i)^($padrao)$"))
}
Conferir 'ponto não vira curinga' (-not [regex]::IsMatch('EngegraphXCRC', '(?i)^(' + (ConvertTo-NextecRegexServico -Nome 'Engegraph.CRC') + ')$'))

Write-Host 'Parte 3: cabeçalho do config.alloy'
$config = @"
// =============================================================================
// nextec:versao      = 2.31.0
// nextec:cliente     = cartorio_mariinha_noronha
// nextec:firewall_bloqueios = nao
// nextec:servicos_extras = Cofre Digital Backup,MSSQL`$SQL2017
// =============================================================================
"@
$lidos = @(Get-ServicosExtrasDoConfig -Content $config)
Conferir 'lê a lista do cabeçalho' (($lidos -join '|') -eq 'Cofre Digital Backup|MSSQL$SQL2017') ($lidos -join '|')
Conferir 'sem cabeçalho: lista vazia' (@(Get-ServicosExtrasDoConfig -Content '// nextec:cliente = x').Count -eq 0)
Conferir 'arquivo vazio: lista vazia' (@(Get-ServicosExtrasDoConfig -Content '').Count -eq 0)
Conferir 'cabeçalho com CRLF' ((@(Get-ServicosExtrasDoConfig -Content "// nextec:servicos_extras = A,B`r`n// x") -join '|') -eq 'A|B')
Conferir 'item editado à mão inválido é ignorado' ((@(Get-ServicosExtrasDoConfig -Content '// nextec:servicos_extras = A,B*,C') -join '|') -eq 'A|C')
$gravado = '// nextec:servicos_extras = {0}' -f ($lidos -join ',')
Conferir 'ida e volta: o que é gravado é lido igual' ((@(Get-ServicosExtrasDoConfig -Content $gravado) -join '|') -eq ($lidos -join '|'))

Write-Host 'Parte 4: filtro de serviços'
$script:SelectedHostFeatureKeys = [string[]]@('sql_server')
$script:ServicosExtras = @('Cofre Digital Backup', 'Engegraph.CRC')
$regex = Get-MonitoredServiceRegex
Conferir 'filtro sem barra invertida antes de cifrão ou espaço' (-not ($regex -match '\\[$ ]'))
foreach ($servico in 'Alloy', 'Cofre Digital Backup', 'Engegraph.CRC', 'MSSQL$SQL2017', 'SQLBrowser') {
    Conferir "filtro casa com $servico" ([regex]::IsMatch($servico, $regex)) $regex
}
Conferir 'filtro não casa com serviço fora da lista' (-not [regex]::IsMatch('Spooler2', $regex))
$script:ServicosExtras = @()
$semExtras = Get-MonitoredServiceRegex
Conferir 'sem extras: filtro não muda' (-not [regex]::IsMatch('Cofre Digital Backup', $semExtras))

Write-Host 'Parte 5: regras de código'
$texto = [IO.File]::ReadAllText($arquivo)
$param = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'ServicosExtras' }
Conferir 'parâmetro -ServicosExtras do tipo string[]' ($null -ne $param -and $param.StaticType -eq [string[]])
Conferir 'versão 2.31.0 ou mais nova' ($texto -match '\$InstallerVersion = "(?<v>\d+\.\d+\.\d+)"' -and [version]$Matches['v'] -ge [version]'2.31.0')
Conferir 'cabeçalho gravado só com host monitorado e lista não vazia' ((Corpo-Funcao 'New-AlloyConfiguration') -match '(?s)if \(\$script:MonitorHost -and \$extrasCabecalho\.Count -gt 0\)\s*\{\s*\[void\]\$builder\.AppendLine\(\("// nextec:servicos_extras = \{0\}"')
Conferir 'leitura da configuração devolve ServicosExtras' ((Corpo-Funcao 'Read-CurrentAlloyConfiguration') -match 'ServicosExtras\s*=\s*@\(Get-ServicosExtrasDoConfig -Content \$content\)')
Conferir 'importação para o menu mantém a lista' ((Corpo-Funcao 'Import-CurrentConfiguration') -match '\$script:ServicosExtras\s*=\s*@\(\$c\.ServicosExtras\)')
Conferir '-Silent e -Atualizar resolvem a lista' ($texto -match '\$script:ServicosExtras = @\(Get-NextecServicosExtrasPadrao\)')
Conferir 'parâmetro informado manda (inclusive vazio)' ((Corpo-Funcao 'Get-NextecServicosExtrasPadrao') -match 'OriginalBoundParameters\.ContainsKey\("ServicosExtras"\)')
Conferir 'simulação mostra a lista' ((Corpo-Funcao 'Save-NextecSimulacao') -match 'servicos_extras = @\(Get-NextecServicosExtrasEfetivos\)')
Conferir 'variável começa sem resolver ($null)' ($texto -match '(?m)^\$script:ServicosExtras = \$null\r?$')

Write-Host ''
if ($script:falhas -gt 0) {
    Write-Host "$script:falhas teste(s) falharam."
    exit 1
}
Write-Host 'Todos os testes passaram.'
exit 0
