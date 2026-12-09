<#
    Testes da parada do serviço Alloy com limite de tempo (instalador 2.33.1 e atualizador 1.1.1).

    Parte 1: instalador e atualizador não usam mais Restart-Service (espera sem limite).
    Parte 2: o TimeoutException real do ServiceController é capturado pelo catch tipado.
    Parte 3: parada normal não encerra processo à força.
    Parte 4: serviço preso em Stop Pending: encerra os processos à força e inicia o serviço.
    Parte 5: se nem o encerramento forçado resolve, falha com erro claro em vez de esperar para sempre.
    Parte 6: serviço já parado só é iniciado.

    Uso: .\Alloy\testes\instalador-windows-parada-servico.testes.ps1      (código de saída 1 se algum teste falhar)
#>
$ErrorActionPreference = 'Stop'
$script:falhas = 0

Add-Type -AssemblyName System.ServiceProcess

function Conferir([string]$nome, [bool]$passou, [string]$detalhe = '') {
    if ($passou) {
        Write-Host "  ok    $nome"
    } else {
        $script:falhas++
        Write-Host "::error file=Alloy/testes/instalador-windows-parada-servico.testes.ps1::$nome $detalhe"
        Write-Host "  FALHA $nome $detalhe"
    }
}

function Ler-Ast([string]$caminho) {
    $tokens = $null
    $erros = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($caminho, [ref]$tokens, [ref]$erros)
    if ($erros) { throw "$caminho tem erro de sintaxe: $($erros[0].Message)" }
    return $ast
}

function Corpo-Funcao($ast, [string]$nome) {
    $f = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $nome }, $true)
    if (-not $f) { throw "Função $nome não encontrada" }
    return $f.Extent.Text
}

$instalador = (Resolve-Path (Join-Path $PSScriptRoot '..\install-nextec-monitoring-windows-v2.ps1')).Path
$atualizador = (Resolve-Path (Join-Path $PSScriptRoot '..\atualizador\nextec-atualizador.ps1')).Path
$astInstalador = Ler-Ast $instalador
$astAtualizador = Ler-Ast $atualizador

Write-Host 'Parte 1: nenhum Restart-Service sem limite'
foreach ($par in @(@('instalador', $astInstalador), @('atualizador', $astAtualizador))) {
    $chamadas = $par[1].FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Restart-Service' }, $true)
    Conferir "$($par[0]): sem chamada ao Restart-Service" ($chamadas.Count -eq 0) "chamadas: $($chamadas.Count)"
}
$fnInstalador = $astInstalador.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Restart-ServicoComLimite' }, $true)
$limitePadrao = $fnInstalador.Body.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'LimiteSegundos' }
Conferir 'instalador: limite padrão de 120 s' ($limitePadrao.DefaultValue.Extent.Text -eq '120') $limitePadrao.DefaultValue.Extent.Text
$fnAtualizador = $astAtualizador.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Restart-ServicoComLimite' }, $true)
$limitePadraoAtu = $fnAtualizador.Body.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'LimiteSegundos' }
Conferir 'atualizador: limite padrão de 120 s' ($limitePadraoAtu.DefaultValue.Extent.Text -eq '120') $limitePadraoAtu.DefaultValue.Extent.Text

Write-Host 'Parte 2: TimeoutException real do ServiceController'
$rodando = Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object -First 1
$capturou = $false
try {
    try { $rodando.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(1)) }
    catch [System.ServiceProcess.TimeoutException] { $capturou = $true }
} catch { }
Conferir 'catch tipado pega o TimeoutException do WaitForStatus' $capturou

# Serviço falso em C#, para o TimeoutException chegar como no ServiceController de verdade.
# Trava = não para no primeiro pedido; Preso = não para nem depois de encerrar à força.
if (-not ('ServicoFalsoNextec' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
public class ServicoFalsoNextec {
    public string Status;
    public bool Trava;
    public bool Preso;
    public bool Matou;
    public bool PediuParada;
    public void Stop() { PediuParada = true; }
    public void Refresh() { }
    public void WaitForStatus(string estado, TimeSpan tempo) {
        if (Preso || (Trava && !Matou)) { throw new System.ServiceProcess.TimeoutException("tempo esgotado"); }
        Status = "Stopped";
    }
}
"@ -ReferencedAssemblies ([System.ServiceProcess.ServiceController].Assembly.Location)
}

function New-ServicoFalso([string]$status, [bool]$trava, [bool]$preso) {
    $o = New-Object ServicoFalsoNextec
    $o.Status = $status
    $o.Trava = $trava
    $o.Preso = $preso
    return $o
}

function Testar-Parada([string]$rotulo, [string]$nomeFuncaoTaskkill, $ast) {
    . ([scriptblock]::Create((Corpo-Funcao $ast $nomeFuncaoTaskkill)))
    . ([scriptblock]::Create((Corpo-Funcao $ast 'Restart-ServicoComLimite')))

    # Substitutos dos comandos que tocam o sistema (definidos depois das funções reais).
    function Get-Service { param($Name, $ErrorAction) return $script:servico }
    function Get-CimInstance { param($ClassName, $Filter, $ErrorAction) return [pscustomobject]@{ ProcessId = 4321 } }
    function Get-Process { param($Name, $ErrorAction) return [pscustomobject]@{ Name = $Name } }
    function Stop-Process { param([Parameter(ValueFromPipeline)]$InputObject, [switch]$Force) process { $script:processosParados += $InputObject.Name } }
    function Start-Service { param($Name) $script:iniciados++ }
    function Write-Warn { param($Mensagem) $script:avisos++ }
    function Write-Log { param($Nivel, $Mensagem) $script:avisos++ }
    Set-Item -Path "function:$nomeFuncaoTaskkill" -Value { param($ProcessId) $script:taskkillPid = $ProcessId; $script:matou = $true; $script:servico.Matou = $true }

    $reiniciar = { $script:matou = $false; $script:taskkillPid = 0; $script:processosParados = @(); $script:iniciados = 0; $script:avisos = 0 }

    Write-Host "Parte 3 ($rotulo): parada normal"
    & $reiniciar
    $script:servico = New-ServicoFalso 'Running' $false $false
    Restart-ServicoComLimite -Nome 'Alloy' -NomesProcesso @('alloy-windows-amd64')
    Conferir "${rotulo}: pediu a parada" $script:servico.PediuParada
    Conferir "${rotulo}: não encerrou processo à força" ((-not $script:matou) -and $script:processosParados.Count -eq 0)
    Conferir "${rotulo}: iniciou o serviço uma vez" ($script:iniciados -eq 1) "iniciados: $($script:iniciados)"

    Write-Host "Parte 4 ($rotulo): Stop Pending"
    & $reiniciar
    $script:servico = New-ServicoFalso 'StopPending' $true $false
    Restart-ServicoComLimite -Nome 'Alloy' -NomesProcesso @('alloy-windows-amd64', 'alloy-service-windows-amd64')
    Conferir "${rotulo}: encerrou a árvore do processo do serviço" ($script:taskkillPid -eq 4321) "pid: $($script:taskkillPid)"
    Conferir "${rotulo}: encerrou os processos pelo nome" (($script:processosParados -join ',') -eq 'alloy-windows-amd64,alloy-service-windows-amd64') ($script:processosParados -join ',')
    Conferir "${rotulo}: iniciou o serviço depois" ($script:iniciados -eq 1) "iniciados: $($script:iniciados)"
    Conferir "${rotulo}: registrou aviso" ($script:avisos -ge 1)

    Write-Host "Parte 5 ($rotulo): continua preso depois do encerramento forçado"
    & $reiniciar
    $script:servico = New-ServicoFalso 'StopPending' $true $true
    $mensagem = ''
    try { Restart-ServicoComLimite -Nome 'Alloy' -NomesProcesso @('alloy-windows-amd64') } catch { $mensagem = $_.Exception.Message }
    Conferir "${rotulo}: falha com mensagem clara" ($mensagem -match 'Stop Pending') $mensagem
    Conferir "${rotulo}: não inicia serviço preso" ($script:iniciados -eq 0) "iniciados: $($script:iniciados)"

    Write-Host "Parte 6 ($rotulo): serviço já parado"
    & $reiniciar
    $script:servico = New-ServicoFalso 'Stopped' $false $false
    Restart-ServicoComLimite -Nome 'Alloy'
    Conferir "${rotulo}: não pede parada" (-not $script:servico.PediuParada)
    Conferir "${rotulo}: só inicia" (($script:iniciados -eq 1) -and (-not $script:matou))
}

Testar-Parada 'instalador' 'Invoke-NextecTaskkill' $astInstalador
Testar-Parada 'atualizador' 'Invoke-Taskkill' $astAtualizador

if ($script:falhas -gt 0) {
    Write-Host "$($script:falhas) teste(s) falharam."
    exit 1
}
Write-Host 'Todos os testes passaram.'
exit 0
