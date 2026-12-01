# Banner de login dos servidores

Aviso de acesso antes da senha e quadro informativo depois do login, nos servidores Linux e Windows da Nextec e dos clientes. O passo a passo completo fica no Confluence, na página "Como configurar o aviso de acesso e o banner de login nos servidores" (espaço Documentação Interna).

## Como aplicar

### Linux

Dentro da sessão SSH do servidor, ajuste as quatro variáveis e cole o bloco:

```bash
TIPO='cliente'               # cliente | nextec
NOME=''                      # Vazio = usa o hostname
FUNCAO='Servidor Escriba'
AMBIENTE='Produção'          # Produção | Homologação | Testes
curl -fsSL https://raw.githubusercontent.com/Sou-Nextec/Scripts/main/Banner/aplicar-banner.sh -o /tmp/aplicar-banner.sh
sudo TIPO="$TIPO" NOME="$NOME" FUNCAO="$FUNCAO" AMBIENTE="$AMBIENTE" bash /tmp/aplicar-banner.sh
```

O `aplicar-banner.sh` baixa os demais arquivos desta pasta, faz backup do que existe e pode ser executado de novo a qualquer momento.

Funciona em qualquer Linux com bash e OpenSSH Server. O script identifica sozinho como o sistema exibe a mensagem de login:

- Ubuntu e Debian: quadro em `/etc/update-motd.d`, executado pelo PAM no login.
- CentOS, RHEL, Rocky, Alma, Fedora, SUSE, Alpine e demais: quadro em `/etc/nextec/motd.d`, executado por `/etc/profile.d/00-nextec-motd.sh` só em login interativo (scp, sftp e rsync não são afetados).
- SSH: o aviso vai em `/etc/ssh/sshd_config.d/01-nextec-aviso.conf` quando o `sshd_config` inclui essa pasta; senão, no início do `sshd_config` (ex.: CentOS 8). Se a configuração ficar inválida, o original volta e nada é recarregado.

### Windows

No PowerShell como administrador, dentro do servidor, edite só os quatro valores no início da linha (entre aspas) e cole a linha inteira:

```powershell
$nome=''; $funcao='Servidor Escriba'; $ambiente='Produção'; $papel='Manter'; Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; & ([scriptblock]::Create((Invoke-WebRequest -UseBasicParsing 'https://raw.githubusercontent.com/Sou-Nextec/Scripts/main/Banner/aplicar-banner.ps1').Content.TrimStart([char]0xFEFF))) -Nome $nome -Funcao $funcao -Ambiente $ambiente -PapelDeParede $papel
```

O que editar:

| Valor | Opções |
| --- | --- |
| `$nome` | Vazio usa o nome real da máquina |
| `$funcao` | Texto livre, por exemplo `Servidor Escriba` |
| `$ambiente` | `Produção` (vermelho), `Homologação` (amarelo) ou `Testes` (verde) |
| `$papel` | `Manter` (painel sobre o papel de parede atual, sem alterá-lo, inclusive com GPO) ou vazio `''` (fundo preto) |

Nos servidores da Nextec, acrescente ` -Tipo nextec` no fim da linha, para receberem versões novas do painel na hora (o padrão é `cliente`).

O `aplicar-banner.ps1` baixa o `quadro-windows.ps1` desta pasta, grava as variáveis, aplica o aviso antes da senha, registra a tarefa agendada que abre o painel dinâmico em cada sessão (console ou RDP) e já o abre na sessão atual. O painel é uma janela ancorada na área de trabalho, atrás das janelas e sem capturar clique, e atualiza CPU, memória, disco, paginação, uptime, processos, usuários e IP a cada 10 segundos; não gera imagem nem altera o papel de parede nem a GPO. Erros ficam em `%LOCALAPPDATA%\Nextec\quadro.log`.

![Painel na área de trabalho do Windows](exemplos/cliente-windows-area-de-trabalho.png)

O painel aparece na hora na sessão em que o instalador rodou, sem sair e entrar. Outras sessões já abertas recebem o painel ao reconectar (console ou RDP) ou desbloquear, e as novas, no login. Pode ser executado de novo a qualquer momento, e é assim que se muda nome, função, ambiente ou papel de parede depois. Para só conferir o visual, sem alterar nada: `.\quadro-windows.ps1 -SalvarEm C:\Temp\quadro.png`.

Validações: o instalador recusa Windows anterior ao 8 / Server 2012, PowerShell anterior ao 5.1 e .NET anterior ao 4.5; em Server Core aplica só o aviso antes da senha. O painel confere na própria tela se apareceu e, se não, troca sozinho o modo de ancoragem (WorkerW no Windows 8 a 11 23H2 e Server 2012 a 2022, Progman no Windows 11 24H2 e Server 2025, janela comum acima da área de trabalho como último recurso). No final, o instalador mostra o resultado dessa conferência na linha `Validação:`.

### Atualização do painel

O instalador também registra a tarefa `Nextec - Atualizar banner da area de trabalho` (SYSTEM, todo dia entre 7h e 9h e 10 minutos depois de ligar), que roda o `atualizar-banner.ps1`:

1. Consulta no GitHub só o último commit que alterou o `quadro-windows.ps1`, sem baixar o arquivo.
2. Mesmo commit da versão instalada: não faz nada.
3. Commit diferente: busca o arquivo daquele commit e confere se veio inteiro. Igual ao instalado: só registra o commit.
4. Servidores `nextec` instalam na hora; servidores `cliente` só quando o commit tem 2 dias ou mais. Assim os servidores da Nextec testam a versão antes dos clientes.
5. Confere a sintaxe, guarda a versão anterior, instala e reabre os painéis. Se nenhum painel voltar em 1 minuto, devolve a versão anterior e não tenta aquele commit de novo.

O registro fica em `C:\ProgramData\Nextec\Banner\atualizacao.log` e o commit instalado em `versao.json`, na mesma pasta. Para instalar a versão do `main` na hora, sem esperar os 2 dias:

```powershell
& 'C:\ProgramData\Nextec\Banner\atualizar-banner.ps1' -Agora
```

Só o `quadro-windows.ps1` é atualizado assim; mudanças no instalador ou no próprio atualizador pedem rodar o instalador de novo. Para reinstalar mantendo os valores já gravados no servidor:

```powershell
$v = { param($n) [Environment]::GetEnvironmentVariable($n, 'Machine') }; $tipo = if ((& $v 'NEXTEC_BANNER_TIPO') -eq 'nextec') { 'nextec' } else { 'cliente' }; $papel = if ((& $v 'NEXTEC_PAPEL_DE_PAREDE') -match '^(preto|remover)') { '' } else { 'Manter' }; Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; & ([scriptblock]::Create((Invoke-WebRequest -UseBasicParsing 'https://raw.githubusercontent.com/Sou-Nextec/Scripts/main/Banner/aplicar-banner.ps1').Content.TrimStart([char]0xFEFF))) -Nome (& $v 'NEXTEC_NOME_SERVIDOR') -Funcao (& $v 'NEXTEC_FUNCAO') -Ambiente (& $v 'NEXTEC_AMBIENTE') -PapelDeParede $papel -Tipo $tipo
```

### Problemas

Se o painel não aparecer, o motivo fica em `%LOCALAPPDATA%\Nextec\quadro.log` do usuário (início, modo de ancoragem, conferência na tela e erros):

```powershell
Get-Content "$env:LOCALAPPDATA\Nextec\quadro.log" -Tail 10
```

Para tirar do servidor, rode esta linha no PowerShell como administrador:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; & ([scriptblock]::Create((Invoke-WebRequest -UseBasicParsing 'https://raw.githubusercontent.com/Sou-Nextec/Scripts/main/Banner/aplicar-banner.ps1').Content.TrimStart([char]0xFEFF))) -Remover
```

A remoção encerra os painéis, apaga a tarefa, as variáveis e a pasta, devolve o aviso antes da senha que existia antes da primeira instalação (ou apaga o aviso, se não havia) e devolve o papel de parede guardado pelo fundo preto para o usuário que rodou. Outros usuários com papel de parede guardado são listados na saída.

Os dois arquivos `.ps1` ficam salvos em UTF-8 com BOM, para o Windows PowerShell 5.1 ler os acentos.

## Arquivos

| Arquivo | Onde vai | Para quê |
| --- | --- | --- |
| `aplicar-banner.sh` | Executado uma vez | Instala tudo: variáveis, quadro, aviso e limpeza das demais mensagens de login (update-motd, `/etc/motd.d` e `/etc/motd`) |
| `aviso-acesso.txt` | `/etc/issue.net` e `/etc/issue` | Aviso legal antes da senha (SSH e console) |
| `05-servidor` | `/etc/update-motd.d/05-servidor` (Ubuntu/Debian) ou `/etc/nextec/motd.d/05-servidor` (demais) | Quadro neutro para servidores de clientes, sem logotipo |
| `05-nextec` | `/etc/update-motd.d/05-nextec` (Ubuntu/Debian) ou `/etc/nextec/motd.d/05-nextec` (demais) | Logotipo e boas-vindas, só para servidores da Nextec |
| `10-nextec-info` | `/etc/update-motd.d/10-nextec-info` (Ubuntu/Debian) ou `/etc/nextec/motd.d/10-nextec-info` (demais) | Identificação e resumo do sistema dos servidores da Nextec |
| `aplicar-banner.ps1` | Executado uma vez | Windows: instala tudo (quadro, variáveis, aviso antes da senha e tarefa agendada) |
| `atualizar-banner.ps1` | `C:\ProgramData\Nextec\Banner\` | Windows: mantém o painel na versão do repositório (clientes com 2 dias de espera) |
| `quadro-windows.ps1` | `C:\ProgramData\Nextec\Banner\` | Windows: painel dinâmico sobre a área de trabalho, com as mesmas informações do quadro Linux, atualizado a cada 10 segundos |
| `exemplos/` | | Telas de exemplo (a do Windows é da versão 2.2.0) |

## Variáveis

Gravadas pelo `aplicar-banner.sh` em `/etc/environment` (Linux) e pelo `aplicar-banner.ps1` nas variáveis de ambiente da máquina (Windows):

| Variável | O que é |
| --- | --- |
| `NEXTEC_NOME_SERVIDOR` | Nome do servidor como a Nextec o chama. Sai em caixa alta, com o hostname entre parênteses. Sem ela, aparece o hostname em caixa alta |
| `NEXTEC_FUNCAO` | Para que o servidor serve |
| `NEXTEC_AMBIENTE` | Produção (vermelho), Homologação (amarelo) ou outro valor, como Testes (verde) |
| `NEXTEC_PAPEL_DE_PAREDE` | Só no Windows. `Manter` (padrão) não mexe no papel de parede nem na GPO; `Preto` (gravado quando o instalador recebe `$papel=''`) troca o papel de parede do usuário por preto liso. `Remover` ainda é aceito e equivale a `Preto`. Para mudar depois, basta rodar o instalador de novo |
| `NEXTEC_OPACIDADE` | Opcional, só no Windows. Opacidade do fundo do painel, de 0 a 255 (padrão 230, 90%); o texto fica sempre opaco. O painel relê o valor a cada segundo, então dá para ajustar com ele aberto |
| `NEXTEC_BANNER_TIPO` | Só no Windows. `cliente` (padrão) recebe versões novas do painel 2 dias depois de publicadas; `nextec` recebe na hora |
| `NEXTEC_QUADRO_LIMITE_MB` | Opcional, só no Windows. Memória máxima do processo do painel, em MB (padrão 300, mínimo 100). Acima disso o painel registra no `quadro.log` e abre um painel novo no lugar dele |

Os valores são tratados só como texto: aspas, barras, quebras de linha e caracteres de controle são ignorados.

## Testes

`testes/testar-banner.sh` testa o instalador Linux em quatro cenários (Ubuntu/Debian, CentOS 8, RHEL 9 e só busybox, como no Alpine), cada um numa cópia isolada do `/etc`, sem alterar a máquina onde roda. Precisa de root, OpenSSH Server, `script` e busybox:

```bash
sudo bash Banner/testes/testar-banner.sh
```

`testes/quadro-windows.testes.ps1` roda no CI a cada push e pull request, e também pode ser rodado à mão:

```powershell
.\Banner\testes\quadro-windows.testes.ps1
```

- Regras de código (qualquer sistema): sem `Get-NetIPConfiguration`, `Get-CimInstance` só pela sessão reaproveitada com descarte das instâncias, sem `Get-Process` no ciclo de coleta, proteção de memória ativa.
- Coleta real (só Windows): executa a coleta 360 vezes (1 hora de painel) e falha se a memória crescer mais de 20 MB ou os handles mais de 60.

Toda correção de bug no painel deve vir com um teste novo aqui, para o mesmo erro não voltar.

## Referências

- NIST SP 800-53, controle AC-8 (System Use Notification): conteúdo do aviso.
- CIS Benchmark do Ubuntu, seção "Command Line Warning Banners": aviso em `/etc/issue.net` e `/etc/issue`, sem sistema operacional nem versão, permissão 644.

## Histórico

| Versão | Data | Mudanças |
| --- | --- | --- |
| 2.1.0 | 2026-10-09 | Windows: instalador único `aplicar-banner.ps1` e `quadro-windows.ps1`, que desenha o quadro no papel de parede com as mesmas informações do Linux (cor do ambiente, carga, disco, memória, paginação, uptime, processos, usuários e IP), sem BGInfo e sem modelo binário; grupo Users resolvido pelo SID, que funciona em Windows em português |
| 2.1.1 | 2026-10-10 | Windows: o quadro é desenhado por cima do papel de parede do usuário (preservado e recuperado do histórico quando já foi sobrescrito), com painel translúcido para manter a leitura; novo parâmetro `-PapelDeParede` (Manter ou Remover) para escolher entre manter ou retirar o papel de parede |
| 2.1.2 | 2026-10-10 | Windows: mais contraste no quadro (painel mais opaco com borda leve, rótulos e rodapé mais claros, rodapé maior); opacidade ajustável por `NEXTEC_OPACIDADE` ou `-Opacidade` |
| 2.1.3 | 2026-10-10 | Windows: novas opções de fundo `Azul` (#0D0035) e `Preto` no `-PapelDeParede` (`Remover` segue valendo como `Azul`); comando de uma linha com os quatro valores editáveis no início |
| 2.1.4 | 2026-10-10 | Windows: fundo liso passa a ser só preto (`Preto`; `Remover` equivale a `Preto`; `Azul` retirado); sem papel de parede nem cor sólida, o quadro também usa preto |
| 2.2.0 | 2026-10-19 | Windows: o quadro deixa de ser imagem aplicada como papel de parede e vira um painel dinâmico (janela ancorada na área de trabalho, atrás das janelas, sem capturar clique ou foco), atualizado a cada 10 segundos, um por sessão (inclusive RDP), recriado após reinício do Explorer ou mudança de resolução; não conflita com GPO de papel de parede; `$papel=''` passa a ser o fundo preto; tarefa sem limite de tempo; novo visual com hierarquia (nome em destaque, etiqueta do ambiente, faixa lateral na cor do ambiente, métricas em amarelo a partir de 80% e vermelho a partir de 90%) e fundo translúcido com texto opaco (opacidade padrão 230); validações de sistema no instalador (Windows 8 / Server 2012, PowerShell 5.1, .NET 4.5, Server Core) e conferência do painel na tela, com troca automática do modo de ancoragem (WorkerW, Progman do 24H2, janela comum) e motivo no `quadro.log`; opção `-Remover`, que devolve o aviso anterior e o papel de parede guardado |
| 2.3.0 | 2026-10-24 | Windows: atualização diária do painel pela tarefa `Nextec - Atualizar banner da area de trabalho` (compara o commit antes de baixar, servidores `nextec` na hora e `cliente` após 2 dias, confere sintaxe, devolve a versão anterior se o painel não abrir); novo parâmetro `-Tipo` no instalador; testes do atualizador no CI |
| 2.2.1 | 2026-10-24 | Windows: corrige o crescimento de memória e handles do painel aberto por dias (uma sessão CIM reaproveitada, instâncias CIM descartadas, IP lido por .NET no lugar do `Get-NetIPConfiguration`, processos descartados, IP, processos e usuários relidos a cada minuto); proteção que reinicia o painel acima de `NEXTEC_QUADRO_LIMITE_MB` |
| 2.4.0 | 2026-11-05 | Linux: `aplicar-banner.sh` passa a funcionar em qualquer distribuição (detecta update-motd ou usa `/etc/profile.d`, grava o aviso no `sshd_config` quando não há `sshd_config.d`, desativa `/etc/motd.d`, recarrega o SSH em systemd, OpenRC ou service, restaura o `sshd_config` se a configuração ficar inválida, backups fora da pasta do quadro); quadros sem depender de `free`, `ps`, `hostname` e `C.UTF-8`; testes em `testes/testar-banner.sh` |
| 2.4.1 | 2026-12-01 | Windows: o instalador libera a leitura da pasta `C:\ProgramData\Nextec\Banner` ao grupo Usuários (SID S-1-5-32-545); em servidores com a herança da pasta Nextec desligada a tarefa do painel terminava com 0xFFFD0000 e o painel não aparecia; servidores já instalados precisam rodar o instalador de novo |
| 2.0.0 | 2026-10-07 | Instalador único `aplicar-banner.sh`; aviso no padrão NIST AC-8, também no console; resumo do sistema no quadro; cor do ambiente; logotipo centralizado com separador; identificação no `10-nextec-info`; limpeza dos scripts de MOTD do Ubuntu |
| 1.0.0 | 2026-10-04 | Primeira versão: `05-nextec` (logotipo Nextec, nome real e nome Nextec do servidor) e `05-servidor` (quadro neutro para clientes, com contato noc@nex.tec.br) |
