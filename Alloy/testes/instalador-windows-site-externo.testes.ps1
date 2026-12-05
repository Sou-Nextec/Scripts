#requires -version 5.1
<#
    Testes do instalador Windows: monitoramento externo de sites (2.32.0).

    Parte 1: separação de esquema, domínio, caminho e query; o que não vai para fora.
    Parte 2: geração dos rótulos do alvo `site` sob Set-StrictMode 3.0, com alvo vindo de
             -BlackboxTarget (sem a propriedade Externo), da coleta, da leitura do arquivo e com opt-out.
    Parte 3: modo silencioso (-BlackboxTarget com quinto campo opcional).

    Uso: .\Alloy\testes\instalador-windows-site-externo.testes.ps1      (código de saída 1 se algum teste falhar)
    Variável NEXTEC_INSTALADOR_WIN aponta para outra cópia do instalador (usada para provar que o teste pega o defeito antigo).
#>
$ErrorActionPreference = 'Stop'
$script:falhas = 0
$arquivo = if ($env:NEXTEC_INSTALADOR_WIN) { $env:NEXTEC_INSTALADOR_WIN } else { (Resolve-Path (Join-Path $PSScriptRoot '..\install-nextec-monitoring-windows-v2.ps1')).Path }

function Conferir([string]$nome, [bool]$passou, [string]$detalhe = '') {
    if ($passou) { Write-Host "  ok    $nome" }
    else { $script:falhas++; Write-Host "::error file=Alloy/install-nextec-monitoring-windows-v2.ps1::$nome $detalhe"; Write-Host "  FALHA $nome $detalhe" }
}

$tokens = $null; $errosSintaxe = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($arquivo, [ref]$tokens, [ref]$errosSintaxe)
if ($errosSintaxe) { throw "instalador com erro de sintaxe: $($errosSintaxe[0].Message)" }

function Texto-Funcao([string]$nome) {
    $f = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $nome }, $true)
    if (-not $f) { throw "Função $nome não encontrada no instalador" }
    return $f.Extent.Text
}
foreach ($funcao in 'Get-SiteExternoPartes', 'ConvertTo-AlloyEscapedString', 'ConvertTo-Slug', 'Read-BlackboxTargets') {
    . ([scriptblock]::Create((Texto-Funcao $funcao)))
}

# Trecho do instalador que escreve os alvos do blackbox na configuração (foreach dentro de New-AlloyConfiguration).
$novaConfig = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-AlloyConfiguration' }, $true)
$laco = $novaConfig.FindAll({ param($n) $n -is [System.Management.Automation.Language.ForEachStatementAst] -and $n.Variable.VariablePath.UserPath -eq 'target' -and $n.Condition.Extent.Text -match 'BlackboxTargets' }, $true) | Select-Object -First 1
if (-not $laco) { throw 'Laço de geração dos alvos Blackbox não encontrado em New-AlloyConfiguration' }
$gerar = [scriptblock]::Create('param($builder) ' + $laco.Extent.Text)

function Gerar-Alvos($alvos) {
    $script:BlackboxTargets = @($alvos)
    $script:Cliente = 'cartorio_teste'; $script:Ambiente = 'producao'; $script:Criticidade = 'medio'; $script:Local = 'matriz'
    $b = New-Object System.Text.StringBuilder
    Set-StrictMode -Version 3.0
    try { & $gerar $b } finally { Set-StrictMode -Off }
    return $b.ToString()
}

Write-Host 'Parte 1: partes do endereço'
$casos = [ordered]@{
    'https://cartoriobruno.not.br'            = 'https|cartoriobruno.not.br|'
    'https://CartorioBruno.not.br/'           = 'https|cartoriobruno.not.br|'
    'http://exemplo.com.br/login'             = 'http|exemplo.com.br|/login'
    'exemplo.com.br'                          = 'http|exemplo.com.br|'
    'https://exemplo.com.br/busca?q=a&p=2'    = 'https|exemplo.com.br|/busca?q=a&p=2'
    'https://exemplo.com.br?tenant=7'         = 'https|exemplo.com.br|/?tenant=7'
    'https://exemplo.com.br/app/#/entrada'    = 'https|exemplo.com.br|/app/'
    'exemplo.com.br/entrar?x=1'               = 'http|exemplo.com.br|/entrar?x=1'
}
foreach ($k in $casos.Keys) {
    $p = Get-SiteExternoPartes -Address $k -Module 'http_2xx_content'
    $obtido = if ($p) { '{0}|{1}|{2}' -f $p.Esquema, $p.Dominio, $p.Caminho } else { 'nulo' }
    Conferir "aceita $k" ($obtido -eq $casos[$k]) $obtido
}
foreach ($k in '192.168.0.5', 'https://10.0.0.1', 'https://monitor.cbq.local', 'https://nas.lan:5001', 'https://exemplo.com.br:8443',
    'https://user@exemplo.com.br', 'ftp://exemplo.com.br', 'localhost', 'https://exemplo.com.br//evil.com', 'https://exemplo') {
    Conferir "recusa $k" ($null -eq (Get-SiteExternoPartes -Address $k -Module 'http_2xx_content'))
}
foreach ($m in 'icmp_ipv4', 'tcp_connect', 'dns_udp') { Conferir "recusa módulo $m" ($null -eq (Get-SiteExternoPartes -Address 'https://exemplo.com.br' -Module $m)) }

Write-Host 'Parte 2: rótulos gerados (StrictMode 3.0)'
$semExterno = [pscustomobject]@{ Name = 'site_x'; Address = 'https://exemplo.com.br/busca?q=a&p=2'; Module = 'http_2xx_ssl'; Type = 'site' }
$saida = $null; $erro = $null
try { $saida = Gerar-Alvos @($semExterno) } catch { $erro = $_.Exception.Message }
Conferir 'alvo site sem a propriedade Externo (vindo de -BlackboxTarget) gera a configuração' ($null -eq $erro) $erro
if ($saida) {
    Conferir 'externo = "sim" por padrão (carga do que já existe)' ($saida -match 'externo\s+=\s+"sim"')
    Conferir 'domínio e esquema' ($saida -match 'dominio\s+=\s+"exemplo.com.br"' -and $saida -match 'esquema\s+=\s+"https"')
    Conferir 'caminho mantém a query' ($saida -match 'caminho\s+=\s+"/busca\?q=a&p=2"') $saida
    Conferir 'módulo do teste segue para a central' ($saida -match 'modulo\s+=\s+"http_2xx_ssl"')
}
$optOut = [pscustomobject]@{ Name = 'site_y'; Address = 'https://exemplo.com.br'; Module = 'http_2xx'; Type = 'site'; Externo = 'nao' }
$s2 = Gerar-Alvos @($optOut)
Conferir 'opt-out grava externo = "nao" e nada mais' ($s2 -match 'externo\s+=\s+"nao"' -and $s2 -notmatch 'dominio')
$ip = [pscustomobject]@{ Name = 'site_z'; Address = 'https://192.168.0.9'; Module = 'http_2xx'; Type = 'site'; Externo = 'sim' }
Conferir 'site com IP não vira externo' ((Gerar-Alvos @($ip)) -notmatch 'externo')
$fw = [pscustomobject]@{ Name = 'fw_matriz'; Address = '192.168.0.1'; Module = 'icmp_ipv4'; Type = 'firewall' }
Conferir 'alvo que não é site não leva rótulo externo' ((Gerar-Alvos @($fw)) -notmatch 'externo')
$auto = [pscustomobject]@{ Name = 'gateway'; Address = '192.168.0.1'; Module = 'icmp_ipv4'; Type = 'rede'; Service = 'conectividade' }
$erro = $null; try { Gerar-Alvos @($auto) | Out-Null } catch { $erro = $_.Exception.Message }
Conferir 'alvo da coleta automática (sem Externo) gera' ($null -eq $erro) $erro

Write-Host 'Parte 3: modo silencioso'
$script:EnableBlackboxResolved = $true
$Silent = $true
$BlackboxTarget = @('site_a|https://exemplo.com.br/?x=1|http_2xx_content|site', 'site_b|https://exemplo.com.br|http_2xx|site|nao', 'fw|192.168.0.1|icmp_ipv4|firewall')
Read-BlackboxTargets
Conferir 'três alvos lidos' ($script:BlackboxTargets.Count -eq 3)
Conferir 'quinto campo vira Externo' ($script:BlackboxTargets[1].Externo -eq 'nao' -and $script:BlackboxTargets[0].Externo -eq '')
$saida = $null; $erro = $null
try { $saida = Gerar-Alvos $script:BlackboxTargets } catch { $erro = $_.Exception.Message }
Conferir 'configuração do modo silencioso gera sem erro' ($null -eq $erro) $erro
if ($saida) {
    Conferir 'site_a medido de fora com query' ($saida -match 'caminho\s+=\s+"/\?x=1"')
    Conferir 'site_b com opt-out' ($saida -match 'externo\s+=\s+"nao"')
}
$BlackboxTarget = @('s|https://exemplo.com.br|http_2xx|site|talvez')
$erro = $null; try { Read-BlackboxTargets } catch { $erro = $_.Exception.Message }
Conferir 'quinto campo inválido é recusado' ($erro -match 'quinto campo')

if ($script:falhas -gt 0) { Write-Host "$($script:falhas) teste(s) falharam"; exit 1 }
Write-Host 'Todos os testes passaram'