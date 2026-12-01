<#
    Testes do Banner/aplicar-banner.ps1: leitura da pasta Banner liberada ao grupo Usuários.

    A tarefa do painel roda no grupo Users (S-1-5-32-545). Em servidores com a herança de C:\ProgramData\Nextec
    desligada (só SYSTEM e Administradores) o painel não abria (tarefa com 0xFFFD0000). Aqui ficam travadas as regras
    que evitam a volta desse erro.

    Parte 1: regras de código (função existe, usa o SID e não o nome do grupo, é chamada depois de instalar os scripts).
    Parte 2: teste real em pasta temporária com herança desligada (só no Windows).

    Uso: .\Banner\testes\aplicar-banner.testes.ps1      (código de saída 1 se algum teste falhar)
#>
$ErrorActionPreference = 'Stop'
$script:falhas = 0
$arquivo = (Resolve-Path (Join-Path $PSScriptRoot '..\aplicar-banner.ps1')).Path

function Conferir([string]$nome, [bool]$passou, [string]$detalhe = '') {
    if ($passou) {
        Write-Host "  ok    $nome"
    } else {
        $script:falhas++
        Write-Host "::error file=Banner/aplicar-banner.ps1::$nome $detalhe"
        Write-Host "  FALHA $nome $detalhe"
    }
}

$tokens = $null
$errosSintaxe = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($arquivo, [ref]$tokens, [ref]$errosSintaxe)
if ($errosSintaxe) { throw "aplicar-banner.ps1 tem erro de sintaxe: $($errosSintaxe[0].Message)" }
$texto = [IO.File]::ReadAllText($arquivo, [Text.Encoding]::UTF8)

Write-Host 'Parte 1: regras de código'
$funcao = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'LiberarLeituraUsuarios' }, $true)
Conferir 'a função LiberarLeituraUsuarios existe' ($null -ne $funcao)
Conferir 'libera pelo SID S-1-5-32-545 (funciona em Windows em qualquer idioma)' ($texto -match [regex]::Escape('*S-1-5-32-545:(OI)(CI)RX'))
Conferir 'dá só leitura e execução, sem escrita' ($texto -notmatch 'S-1-5-32-545:\(OI\)\(CI\)(F|M|W)')
$posCopia = $texto.IndexOf('Copy-Item -LiteralPath $novoAtualizador -Destination $Atualizador')
$posChamada = $texto.IndexOf('LiberarLeituraUsuarios $Pasta')
Conferir 'é chamada depois de copiar o quadro e o atualizador' ($posCopia -ge 0 -and $posChamada -gt $posCopia)
Conferir 'a falha do icacls interrompe a instalação' ($funcao -and $funcao.Extent.Text -match 'LASTEXITCODE' -and $funcao.Extent.Text -match 'Falha')

Write-Host 'Parte 2: teste real com herança desligada'
if ($IsLinux -or $IsMacOS) {
    Write-Host '  pulado (só no Windows)'
} elseif ($funcao) {
    function Falha([string]$m) { throw $m }
    . ([scriptblock]::Create($funcao.Extent.Text))
    $pasta = Join-Path ([IO.Path]::GetTempPath()) ("nextec-banner-teste-" + [guid]::NewGuid())
    try {
        New-Item -ItemType Directory -Path $pasta -Force | Out-Null
        & icacls.exe $pasta /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        $antes = (Get-Acl $pasta).Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-545' }
        Conferir 'antes: o grupo Usuários não tem acesso' (-not $antes)
        LiberarLeituraUsuarios $pasta
        $depois = (Get-Acl $pasta).Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-545' }
        Conferir 'depois: o grupo Usuários lê e executa' ($depois -and (($depois.FileSystemRights.ToString()) -match 'ReadAndExecute'))
        Conferir 'depois: o grupo Usuários não escreve' ($depois -and (($depois.FileSystemRights.ToString()) -notmatch 'Write|Modify|FullControl'))
        Conferir 'repetir o comando não muda nada (idempotente)' ($(LiberarLeituraUsuarios $pasta; $true))
        $erro = $null
        try { LiberarLeituraUsuarios (Join-Path $pasta 'nao-existe') } catch { $erro = $_ }
        Conferir 'pasta inexistente interrompe com mensagem clara' ($null -ne $erro -and $erro.Exception.Message -match 'Não consegui liberar')
        $global:LASTEXITCODE = 0
    } finally {
        Remove-Item -LiteralPath $pasta -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($script:falhas -gt 0) { Write-Host "$($script:falhas) teste(s) falharam."; exit 1 }
Write-Host 'Todos os testes passaram.'
exit 0
