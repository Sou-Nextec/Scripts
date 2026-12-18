# Changelog do monitoramento Nextec

O que mudou nos instaladores, na Coleta Complementar e no atualizador automático. As entradas mais recentes ficam no topo.

Os números de versão seguem `MAIOR.MENOR.CORREÇÃO`:

- **MAIOR**: muda quando é preciso fazer algo à mão nas máquinas;
- **MENOR**: recurso novo;
- **CORREÇÃO**: ajuste sem mudança de comportamento.

| Componente | Arquivo | Versão atual |
| --- | --- | --- |
| Instalador Linux | `install-nextec-monitoring-linux-v2.sh` | 2.20.0 |
| Instalador Windows | `install-nextec-monitoring-windows-v2.ps1` | 2.34.0 |
| Coleta Complementar | `coleta-complementar/` | 1.7.0 |
| Atualizador automático | `atualizador/` | 1.1.1 |

## 2026-12-18

### Instalador Linux 2.20.0 e Windows 2.34.0, leitura SNMP de NAS

- **NAS com perfil de leitura lento.** Alvo SNMP do tipo `storage` passa a sair com `walk_params = "lento"` (30 s por pacote e 1 tentativa), e o bloco `walk_param "lento"` só é escrito quando há NAS. O QNAP da DTV levou de 27 s (04/12) a 53 s (18/12) por leitura, com o volume cheio e snapshots montados; o ajuste feito só no `config.alloy` do cliente em 14/12 era sobrescrito quando o instalador regerava o arquivo (atualização, "Ver e alterar"), e a leitura voltava a perder dados.
- **Timeout do scrape SNMP de 60 s para 110 s.** O intervalo continua em 120 s. Com 60 s, uma leitura de 44 s estourava a qualquer oscilação do NAS, o ciclo inteiro se perdia (up=0) e o painel mostrava "NAS sem resposta". Vale para todos os alvos SNMP; os que respondem em segundos não mudam.
- **Testes.** `Alloy/testes/instalador-linux-snmp-nas.testes.sh` (gera o config de verdade com NAS e firewall) e `Alloy/testes/instalador-windows-snmp-nas.testes.ps1`.
- **Precisa de ação nas máquinas?** Não. Quem já tem NAS recebe o perfil e o timeout novos na próxima atualização do instalador, pelo atualizador automático. Servidor com config editado à mão volta ao padrão do instalador na regeração.

## 2026-12-09

### Instalador Windows 2.33.1 e atualizador 1.1.1

- **Reinício do Alloy com limite de tempo.** O reinício do serviço usava `Restart-Service`, que espera a parada sem limite. Em 10/10 e 09/12/2026 o Alloy ficou em "Stop Pending" (processo filho preso) e a instalação esperou até o atualizador desistir (código 124), deixando o servidor sem enviar dados ao NOC. Agora o serviço tem 120 s para parar; passado isso, os processos dele são encerrados à força e o serviço é iniciado. A volta da versão anterior (rollback) do atualizador usa o mesmo limite.

## 2026-12-08

### Instalador Linux 2.19.0 e Windows 2.33.0, Coleta Complementar 1.7.0, atualizador 1.1.0 e espelho em noc.nex.tec.br

- **Cliente libera só o NOC.** Instalador, módulos SNMP, Coleta Complementar, atualizador, manifesto assinado e binários do Alloy passam a ser baixados de `https://noc.nex.tec.br/instalador/` (container `instalador_nextec` na central, atrás do Nginx Proxy Manager). O GitHub deixa de ser exigido no cliente e o repositório pode ficar privado.
- **Caminhos do espelho.** `/windows` e `/linux` (atalhos do instalador), `/main/Alloy/...` (cópia da main, com `manifesto.json`, `.sig` e `pausa.json`), `/arquivos/<commit>/Alloy/...` (arquivos fixados que o manifesto assinado cita), `/alloy/v<versão>/` e `/alloy/latest/` (binários do Alloy, conferidos pelo SHA-256 da Grafana na publicação) e `/ip` (IP público de quem consulta).
- **Segurança igual.** A verificação não muda: manifesto assinado (RSA 4096), SHA-256 de cada arquivo e do Alloy, rejeição de manifesto vencido ou de sequência menor. Só o endereço de download mudou.
- **Linux.** A primeira instalação por pacote ainda usa `apt.grafana.com` ou `rpm.grafana.com`. Atualização e instalação pelo binário usam o espelho.
- **IP público.** A primeira consulta é `noc.nex.tec.br/instalador/ip`; ipify, ifconfig.me e icanhazip ficam só como reserva.
- **Publicação.** `publicar-versao.py` monta as URLs do espelho, confere que o espelho entrega cada arquivo antes de assinar e envia manifesto, assinatura e pausa ao espelho na hora. O novo `espelho.py` envia os arquivos do commit, a cópia da main e os binários do Alloy. Clientes já instalados continuam lendo o manifesto no GitHub até receberem esta versão.
- **Testes.** `Alloy/testes/espelho-instalador.testes.py`, no CI.
## 2026-12-03

### Instaladores Linux 2.18.0 e Windows 2.32.0, monitoramento duplo de sites

- **Site medido por dentro e por fora.** Alvo de conectividade do tipo `site`, com teste HTTP e domínio público, passa a sair com os rótulos `externo="sim"`, `dominio`, `esquema` e (se houver) `caminho`. A central lê esses rótulos, repete o teste pela internet (`origem="blackbox_externo"`) e o NOC só abre "Site fora" (Alerta, 5 min) quando as duas visões falham. Só uma visão fora gera Aviso (5 min), para a equipe saber e informar o cliente.
- **Configuração existente.** Alvo `site` antigo, sem o rótulo, entra como `sim` se o endereço for público. IP, porta, usuário, domínio interno (`.local`, `.lan`, `.corp` e parecidos) e testes que não são HTTP ficam só por dentro.
- **Sair do monitoramento externo.** Pergunta "Monitorar também de fora, pela Nextec?" (padrão sim) no console e coluna "Medir de fora" na tela do Windows; a escolha "não" fica gravada como `externo="nao"`.
- **Central.** `central/gerar-alvos-externos.py` (a cada minuto) monta os alvos externos a partir do Prometheus, com as mesmas regras de endereço, e recusa nome que não resolve para IP público. Duas sondas de controle (Google e Cloudflare) avisam se a própria central ficou sem internet.
- **Testes.** `central/testes/`: gerador (validação de endereço, nome único, saída atômica, Prometheus fora) e as mesmas decisões nos dois instaladores.
- **Mesmo teste nas duas sondas.** O módulo do teste interno (`http_2xx`, `http_2xx_ssl` ou `http_2xx_content`) vai no rótulo `modulo` e a central usa o mesmo; o `caminho` mantém a query da URL (só o fragmento `#...` sai). O `central/externos-blackbox.yml` é cópia exata dos módulos do instalador Linux (mesmo timeout e mesmas regras), e um teste confere os dois.
- **Windows, modo silencioso.** `-BlackboxTarget` aceita quinto campo opcional `sim` ou `nao` (medir de fora), e alvo `site` passado assim gera a configuração sob `Set-StrictMode 3.0` (antes falhava por falta da propriedade `Externo`).
- **Regras do NOC no repositório.** `central/grafana/regras/*.json` (Site fora, Site inacessível só de dentro, Site inacessível só de fora e os ajustes de Serviço monitorado fora e lento) e `central/grafana/aplicar-regras-noc.py`, que grava cada regra por uid (PUT ou POST, sem tocar no grupo inteiro), simula por padrão e lê a credencial só do ambiente.
- **Testes.** `central/testes/` (gerador, query e módulo, espelho dos módulos, mesmas decisões nos dois instaladores), `central/grafana/testes/` (regras e aplicação) e `Alloy/testes/instalador-windows-site-externo.testes.ps1` (Windows no 5.1 e no 7, incluindo alvo vindo de `-BlackboxTarget`).
- **Sonda externa só sai para a internet pública.** O blackbox da central usa `central/proxy-saida-publica.py` (`proxy_url` em todos os módulos de `externos-blackbox.yml`). O proxy resolve o nome na hora de conectar, só conecta no endereço conferido (nunca no nome), exige que todos os endereços sejam públicos e libera só as portas 80 e 443. Vale para cada salto de redirecionamento. A conferência de DNS do gerador continua, mas só como filtro. Trecho do compose em `central/proxy-saida-publica.compose.yml`; se o proxy cair, as sondas de controle falham e os alertas externos ficam calados.
- **"Site fora" só com a sonda externa medindo e falhando.** Saiu da regra o caminho que alertava com a sonda interna sozinha quando não havia amostra externa há 15 minutos. Site marcado para medir por fora e sem medição da central gera o Aviso novo "Site sem sonda externa" (`nx-site-sem-sonda-externa`, 5 min), sem Alerta.
- **Site sem esquema na URL.** Host sem `http://` ou `https://` passa a sair com `esquema="http"` nos dois instaladores e no gerador, o mesmo que o Blackbox do cliente faz, para as duas sondas medirem o mesmo endereço.
- **Lista externa respeita opt-out e edição.** O gerador olha todas as sondas internas de site, fica com a configuração de amostra mais recente de cada (cliente, host) e só então filtra `externo="sim"`. Quem desligou a medição por fora, ou trocou endereço ou módulo, deixa de ser medido pela série antiga. A regra de endereço público do gerador também passou a recusar multicast, NAT64, 6to4 e Teredo (igual à do proxy, com teste de paridade).
- **Fora desta entrega.** Nada foi publicado para a frota (sem `publicar-versao.py`); a primeira aplicação é no Cartório Bruno Quintiliano, à mão.
## 2026-12-01

### Instalador Windows 2.31.0, serviços extras por servidor

- **Serviços próprios de cada servidor no monitoramento.** O parâmetro `-ServicosExtras` recebe nomes de serviço (como em `Get-Service`), separados por vírgula, que o NOC passa a acompanhar além da lista padrão (serviços do sistema do cartório, agente de backup e semelhantes). Antes, serviço incluído à mão no `config.alloy` sumia na próxima atualização automática.
- **Lista mantida.** Fica no cabeçalho do `config.alloy` (`// nextec:servicos_extras = Nome1,Nome2`) e sobrevive a "Reconfigurar", "Ver e alterar" e `-Atualizar`. Sem o parâmetro, vale a lista gravada; `-ServicosExtras ''` limpa.
- **Nomes aceitos.** Letras, números, ponto, hífen, sublinhado, cifrão e espaço. Ponto, cifrão e espaço vão para o filtro como classe de caractere, sem barra invertida, que o Alloy recusaria.
- **Testes.** `Alloy/testes/instalador-windows-servicos-extras.testes.ps1`, no 5.1 e no 7; roda no CI.
### Instalador Linux 2.17.3, leituras sem saída antecipada do awk

- **Fechados os dois últimos pipelines com `awk` que saía no primeiro acerto.** A detecção do IP do iDRAC (`ipmitool lan print`) e o IP local usado no aviso do syslog (`ip route get`) usavam `exit`. Com `pipefail` isso pode devolver 141 (SIGPIPE) e derrubar o instalador, o mesmo defeito corrigido na 2.17.2 para o `apt-cache`. Agora o `awk` lê tudo e guarda só o primeiro acerto.
- **Sem mudança de comportamento.** A saída das duas funções é a mesma.
- **Testes.** `Alloy/testes/instalador-linux-sigpipe.testes.sh`: saída longa nos dois casos, com o `awk` antigo reproduzindo o 141 e o novo passando.

### Instalador Windows 2.30.1, credenciais SNMP mantidas no -Atualizar

- **Corrigida a perda das credenciais SNMP ao regerar a configuração.** O `-Atualizar` (atualizador automático) e o "Ver e alterar" do menu regeravam o `config.alloy` sem ler o `snmp-auth.yml`. O bloco SNMP voltava ao formato `config_file = "snmp.yml"` e todo alvo cuja credencial estava no arquivo separado (SNMP v3, iDRAC) parava com "Unknown auth". Visto no Cartório Maria José depois da atualização para a 2.30.0. Agora as credenciais instaladas são relidas antes de regerar, e a geração do bloco SNMP também confere o arquivo antes de escolher o formato.
- **Serviço Alloy com início atrasado e reinício automático.** Com início automático simples o serviço às vezes não subia depois do boot, sem erro no log. O instalador passa a configurar início automático atrasado e reinício em falha (1 min, 1 min, 5 min) sempre que reinicia o serviço.
- **Servidores já afetados.** Rodar o `-Atualizar` com esta versão volta o formato separado, desde que o `snmp-auth.yml` ainda exista (o instalador não o apaga).
- **Linux.** O instalador Linux decide o formato pela existência do `snmp-auth.yml` e não tem o problema.
- **Testes.** `Alloy/testes/instalador-windows-snmp-auth.testes.ps1`, no 5.1 e no 7; roda no CI.

## 2026-11-29

### Módulo SNMP do pfSense sem begemotIfMaxspeed

- **Corrigida a coleta do pfSense que falhava inteira.** O pfSense devolve vários valores para o `begemotIfMaxspeed`, que o módulo trata como valor único. O Alloy recusava a coleta toda do firewall ("was collected before with the same name and label values") e o equipamento aparecia como sem resposta no NOC. A métrica saiu do `pfsense.yml` (nenhum painel a usa).
- **Servidores já instalados.** O `snmp.yml` baixado antes desta data ainda tem a métrica: ao reconfigurar o SNMP pelo menu do instalador, o arquivo novo é baixado. No DTV o ajuste foi feito à mão em 29/11/2026.
- **Testes.** `python3 Alloy/testes/snmp-modulos.testes.py` confere que nenhum módulo repete nome de métrica e que o `begemotIfMaxspeed` não volta ao pfSense; roda no CI.

## 2026-11-23

### Instalador Linux 2.17.2, atualização automática com versão fixa do Alloy

- **Corrigido o erro 141 na atualização automática em Debian e Ubuntu.** Quando o manifesto define a versão do Alloy, o instalador procura essa versão na lista do repositório da Grafana. A busca saía no primeiro acerto, o `apt-cache` morria por SIGPIPE e, com `pipefail`, o instalador terminava com código 141 em `install_alloy_apt`. O atualizador voltava para a versão anterior e marcava a versão como falha no servidor. Agora a busca lê a lista inteira.
- **Quando valia.** Em toda instalação ou atualização com versão do Alloy definida pelo manifesto, em servidores com apt. Nada muda quando a versão não é definida.
- **Servidores já afetados.** O atualizador deixa de tentar a versão que falhou (`falhou_antes`) e só tenta de novo quando sair uma versão nova com esta correção.
- **Testes.** `bash Alloy/testes/instalador-linux-alloy-versao.testes.sh`, com uma lista de versões longa, para o SIGPIPE aparecer sempre.

## 2026-11-21

### Instalador Linux 2.17.1, credenciais em RHEL, Rocky, Alma e CentOS

- **Corrigido o carregamento das credenciais em RHEL, Rocky, Alma e CentOS.** O serviço do Alloy dessas distribuições lê `/etc/sysconfig/alloy`, e não `/etc/default/alloy`, onde o instalador grava as credenciais. Antes o serviço subia sem elas e o envio ao NOC falhava com erro 401. Agora o instalador cria o arquivo `/etc/systemd/system/alloy.service.d/nextec-env.conf`, que faz o serviço ler também o `/etc/default/alloy`, e confere que o systemd o aplicou antes de reiniciar.
- **Quando vale.** Em toda instalação, reconfiguração e `--atualizar`, sempre que o serviço do Alloy não lê o `/etc/default/alloy`. Em Debian e Ubuntu nada muda. Rodar de novo não altera o que já está certo, e um arquivo criado à mão com esse nome é regravado no mesmo formato.
- **Servidores já instalados.** Basta rodar o instalador com `--atualizar`; não é preciso criar o arquivo à mão. O atualizador automático só entrega esta versão depois que o manifesto for renovado.
- **Testes.** `bash Alloy/testes/instalador-linux-rpm-env.testes.sh`, com unidades de Debian, RPM e fallback binário e o systemctl simulado.

## 2026-11-17

### Instalador Linux 2.17.0, bloqueios de entrada do firewall

- **Por que.** Mesma coleta do Windows 2.30.0, para a regra de alerta e os painéis valerem para os dois sistemas.
- **Opção nova, desligada por padrão.** Item "Bloqueios de entrada do firewall (ufw, firewalld, nftables ou iptables)" na lista de recursos, também em "Alterar a configuração" > "Recursos". Só aparece habilitado com servidor monitorado. A resposta fica em `/etc/nextec/instalacao.conf` (`ENABLE_FIREWALL`) e é mantida pelo `--atualizar`; instalação anterior sem a chave fica desligada.
- **De onde vem.** Log do kernel pelo journal (`loki.source.journal` com `_TRANSPORT=kernel`, últimos 10 min na primeira leitura). O usuário `alloy` entra no grupo `systemd-journal`.
- **O que chega ao Loki (`servico="firewall_linux"`, `canal="firewall"`).** Só pacote recebido (`IN=` preenchido e `OUT=` vazio) com prefixo de bloqueio (block, drop, reject ou deny, como `[UFW BLOCK]` e o `LogDenied` do firewalld), TCP ou UDP. Descarta loopback na origem e, no destino, multicast, broadcast limitado (255.255.255.255) e o broadcast direto das redes do próprio servidor (lido do `ip addr` na geração do config). Host terminado em .255 de rede maior que /24 continua sendo registrado. Mensagem no formato do Windows, trocando o sistema: `🔐 EQUIPAMENTO · Bloqueio no firewall do Linux · protocolo origem → porta`.
- **Limite.** Freio de 20 linhas por segundo (burst 100), igual ao Windows.
- **Sem registro.** O instalador não liga o firewall nem cria regra de registro. A detecção mostra o firewall ativo e avisa quando ele não registra os bloqueios (ufw com logging desligado, firewalld com LogDenied off, nftables ou iptables sem regra de log). Regras criadas só pelo Docker não contam como firewall.
- **Testes.** `bash Alloy/testes/instalador-linux-firewall.testes.sh` (com `ALLOY_BIN` apontando para o binário, roda também o `alloy validate`). O teste de discos passou a ler a versão do próprio instalador.

### Instalador Windows 2.30.0, bloqueios de entrada do Firewall do Windows

- **Por que.** O bloco que lê o `pfirewall.log` tinha sido colado à mão no `config.alloy` de um servidor e se perderia na próxima reconfiguração ou atualização. Agora é uma opção do instalador.
- **Opção nova, desligada por padrão.** No modo interativo aparece como "Bloqueios de entrada do Firewall do Windows (pfirewall.log)" (lista de recursos, tela e item "Coleta de logs" do menu "Ver e alterar"). No `-Silent`, o parâmetro é `-ColetarBloqueiosFirewall` (apelido `-EnableFirewallLogs`). Exige modo que monitore o host.
- **Resposta mantida.** Fica no cabeçalho do `config.alloy` (`// nextec:firewall_bloqueios = sim`) e sobrevive a "Reconfigurar", "Ver e alterar" e `-Atualizar`. Sem o parâmetro, o `-Silent` mantém o que já está gravado; `-ColetarBloqueiosFirewall:$false` desliga. Config sem o cabeçalho que já tenha o componente `firewall_windows` (bloco colado à mão) é lida como ligada e passa a ser regerada pelo instalador, sem duplicar.
- **O que chega ao Loki (`servico="firewall_windows"`, `canal="firewall"`).** Só bloqueios recebidos: descarta cabeçalho, linha vazia e linha que não começa com data, ação ALLOW, tráfego SEND, loopback na origem e, no destino, multicast, broadcast limitado (255.255.255.255) e o broadcast direto das redes do próprio servidor (calculado dos endereços IPv4 na geração do config). Host terminado em .255 de rede maior que /24 continua sendo registrado. Rótulos padrão (cliente, host, servico, tipo, ambiente, os, origem, criticidade, local, canal). Mensagem no formato `🔐 EQUIPAMENTO · Bloqueio no firewall do Windows · protocolo origem → porta`.
- **Limites.** Lê só o que chega depois da ativação (`tail_from_end`) e aplica o freio de 20 linhas por segundo (burst 100), para varredura de porta não saturar o link do cliente.
- **Log ausente.** O instalador não liga o firewall nem muda perfis. Se o `pfirewall.log` não existir, o resumo avisa que os bloqueios só serão registrados com o Firewall do Windows ligado e o registro de conexões bloqueadas ativo.
- **Servidor já instalado** só muda se alguém ligar a opção; as demais coletas ficam como estão.
- **Testes.** `.\Alloy\testes\instalador-windows-firewall.testes.ps1`.

## 2026-11-04

### Instalador Windows 2.29.0, eventos e ERRORLOG do SQL Server

- **Por que.** O alerta de serviço parado do MSSQL não mostrava quem parou o serviço: os eventos informativos do Service Control Manager e o ERRORLOG não eram coletados, só erro e aviso.
- **Eventos do sistema (`canal="sql_sistema"`).** Em servidor com instância SQL detectada e logs ligados, entram os eventos 7036 e 7040 só dos serviços SQL (o filtro roda no Alloy), mais 7045, 1074, 6005, 6006 e 6008. Mostram parada e início do serviço, desligamento solicitado e desligamento inesperado.
- **ERRORLOG (`canal="sql_errorlog"`, `servico="sql_errorlog"`).** Uma fonte por instância, com o caminho lido do registro (argumento `-e` do serviço), leitura em UTF-16LE e registros de várias linhas agrupados. Rótulo extra `instancia`. Limite de 20 linhas por segundo.
- **Fora dos painéis atuais.** Canais novos, separados de `system`, para não entrarem nas contagens de erro e aviso existentes.
- **Servidor já instalado** recebe na próxima atualização ou ao rodar o instalador. Sem instância SQL, a configuração não muda.

### Instalador Linux 2.16.0 e Coleta Complementar 1.6.0, saúde dos discos

- **Módulo `discos`.** A Coleta Complementar lê o SMART dos discos físicos (NVMe e SATA/SAS) com o `smartctl` a cada 10 minutos e grava `nextec_disco_*{disco, modelo, serie}` em `textfile/coleta_complementar_discos.prom`. Alimenta a regra "Disco NVMe com problema" em todos os servidores Linux, não só no `nxt-srv-hv01`.
- **SATA.** Setores realocados, pendentes e incorrigíveis (atributos 5, 197 e 198) somados em `nextec_disco_erros_midia`; vida útil pelo atributo 177, 231 ou 233. SAS: lista de defeitos crescida e indicador de desgaste.
- **RAID.** Discos atrás de Dell PERC e LSI/Broadcom MegaRAID entram um a um (`disco="megaraid_disk_00"`), pela varredura do `smartctl --scan-open`; o volume lógico da controladora não entra.
- **Sem falso alarme de VM.** Disco virtual, lógico e removível ficam de fora. Um disco sem resposta vira evento `disco_evento` (`disco_sem_resposta`, `disco_voltou`) e `nextec_disco_leitura_ok = 0`, sem apagar os outros. HD em espera não é acordado.
- **Instalador.** Item novo "Saúde dos discos" no checklist (e pergunta no `--somente-coleta`), marcado quando há disco físico ou volume RAID e desmarcado em VM ou container. Instala o `smartmontools` sem pacotes recomendados e desliga o `smartd` que vem com ele. O resumo final mostra quantos discos foram encontrados.
- **Atualização.** Grava `ENABLE_DISCOS` em `/etc/nextec/instalacao.conf`. Instalação antiga, sem a chave, liga sozinha quando o servidor tem disco físico; a resposta gravada é respeitada. Falha passageira ao instalar o pacote não desliga o módulo.
- **Coleta avulsa (`nxt-srv-hv01`).** Enquanto `textfile/smart.prom` existir, o módulo não grava (evita série duplicada no Alloy) e o `verificar` avisa. Depois de receber a versão, remover `nextec-smart.timer`, `/usr/local/sbin/nextec-smart.py` e `textfile/smart.prom`; o módulo assume na rodada seguinte.
- **Windows.** A Coleta Complementar do Windows só acompanha o número da versão (1.6.0), sem mudança de comportamento.
- **Testes.** `python3 -m unittest discover -s Alloy/coleta-complementar/testes` e `bash Alloy/testes/instalador-linux-discos.testes.sh`.

## 2026-10-21

### Instalador Windows 2.28.0, Windows em português e Speedtest

- **Credenciais protegidas em Windows em português.** A restrição de acesso à chave do registro do Alloy e aos arquivos de credencial usa os SIDs de SYSTEM e Administradores. Antes o instalador procurava o grupo pelo nome em inglês (`BUILTIN\Administrators`), não achava no Windows em português e deixava a senha do NOC legível por usuários locais, com o aviso "Não foi possível converter algumas ou todas as referências de identidade".
- **Speedtest não é mais desligado na instalação.** O instalador rodava um teste de velocidade completo só para aceitar a licença da Ookla; o texto da licença sai no stderr e o Windows PowerShell 5.1 transformava isso em erro, desligando o item. Agora ele só confere a versão do binário. A licença continua aceita pela Coleta Complementar em cada execução.
- Servidor já instalado com o aviso: rode o instalador de novo (ou aguarde a atualização) para aplicar a ACL e ligar o Speedtest.

## 2026-10-09

### Instalador Windows 2.27.0, sessões de usuário

- **Últimos logins no painel Nextec | Servidor.** Com os logs de segurança ligados, o Alloy passa a enviar o canal `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` (eventos 21, 23, 24 e 25: entrada, saída, desconexão e reconexão por RDP ou console), com `canal="sessoes"`. Antes o painel ficava vazio em todos os servidores.
- Volume baixo: o canal só registra sessão interativa, diferente do 4624, que continua fora. Logon por SSH no Windows não aparece aqui.
- Servidor já instalado recebe na próxima atualização ou ao rodar o instalador.

## 2026-10-07

### Instalador Windows 2.26.0, coletor textfile por padrão

- **Métricas próprias do servidor.** O exporter `system` passa a ter o coletor `textfile`, lendo `C:\Program Files\GrafanaLabs\Alloy\textfile_inputs` (pasta criada pelo instalador). Qualquer monitoramento novo do servidor é um processo gravando um `.prom` nessa pasta; `cliente`, `host` e os demais rótulos vêm do Alloy. Pasta vazia não gera métrica.
- **Formato.** UTF-8 sem BOM, quebra de linha no fim, gravado em `.tmp` e renomeado para `.prom`. Arquivo inválido aparece em `windows_textfile_scrape_error = 1` e não derruba os outros coletores.
- **Servidor já instalado.** Recebe na próxima atualização ou ao rodar o instalador. À mão: incluir `"textfile"` em `enabled_collectors` do exporter `system`, o bloco `textfile { text_file_directory = ... }`, criar a pasta e reiniciar o serviço Alloy.
- O textfile no exporter `system` deixa de indicar o Speedtest antigo na leitura da configuração; isso só vale quando a pasta configurada é a do Speedtest.

### Módulo SNMP FortiGate, saúde dos links do SD-WAN

- **SD-WAN no painel Nextec | Firewall.** O módulo `fortigate` passa a ler a tabela de testes de saúde do SD-WAN (`fgVWLHealthCheckLinkTable`): estado, latência, jitter e perda de cada link, com o nome do teste e a interface. Alimenta os painéis "Saúde dos links e testes", "Latência por link" e "Perda de pacotes por link", que antes ficavam vazios em FortiGate. Exige teste de saúde (Performance SLA) configurado no equipamento.
- Latência, jitter e perda vêm em texto do FortiGate e são convertidos em número no próprio módulo. Os servidores recebem o módulo novo na próxima atualização ou ao rodar o instalador.

### Instaladores Windows 2.25.0 e Linux 2.15.0, syslog dos equipamentos

- **Syslog dos equipamentos SNMP.** Todo servidor com equipamento SNMP cadastrado passa a receber o syslog deles: 5514/udp no formato BSD (RFC3164: pfSense, OPNsense, MikroTik, SonicWall e a maioria dos switches) e 5515/udp no RFC5424 (FortiGate, com `set format rfc5424`). Liga sozinho na próxima atualização, sem pergunta nova.
- **Só quem está cadastrado.** O IP de quem envia define `host`, `tipo`, `os` e `servico`, iguais aos do SNMP. Mensagem de IP fora do cadastro é descartada, porque o nome que vem na mensagem não é confiável. No Windows, a regra "Nextec: syslog dos equipamentos" do Firewall libera as duas portas só para esses IPs; no Linux, o mesmo vale para ufw ou firewalld ativos.
- **Eventos prontos para o painel e os alertas.** Cada linha vira JSON com o texto original em `_entry` e, quando reconhecida, `evento`, `usuario`, `ip_origem`, `via` e `detalhe`: login, logout e falha de login de administrador, alteração de configuração, VPN de usuário (conectou, desconectou, falha), túnel IPsec (subiu, caiu), link (caiu, voltou) e ameaça bloqueada. O rótulo `nivel` sai da severidade do syslog. Alimenta a auditoria do painel Nextec | Firewall e os alertas de login e de alteração de configuração.
- **Sem tráfego por regra.** O `filterlog` do pfSense e o `type="traffic"` do FortiGate são descartados: o volume é alto e o painel não usa.
- **Credencial do Loki.** Servidor que passa a enviar logs só por causa do syslog usa a credencial do remote_write, como no modo silencioso.

### Instaladores Windows 2.24.0 e Linux 2.14.0

- **iDRAC no painel do servidor.** O alvo SNMP do iDRAC ganha o rótulo `servidor` com o host dono dele. O painel Nextec | Servidor mostra a seção "Hardware (iDRAC)" só quando o servidor escolhido é Dell com iDRAC cadastrado. Instalações da 2.23.0 passam a gravar o rótulo na próxima atualização.

### Instaladores Windows 2.23.0 e Linux 2.13.0, módulos SNMP de NAS e iDRAC

- **NAS.** Módulos SNMP novos: `qnap` (QTS e QuTS hero), `synology` (DSM), `truenas` (CORE e SCALE) e `nas`, genérico para Asustor, TerraMaster, WD e outros com net-snmp. Coletam discos (estado, SMART e temperatura), RAID e pools, volumes (tamanho e livre), ventoinhas, fontes, temperatura, CPU e memória. As métricas levam o prefixo do fabricante (`qnap*`, `syno*`, `truenas*`).
- **Dell iDRAC.** Módulo `dell` (iDRAC 7 a 10): estado geral e por componente, temperaturas, ventoinhas, fontes, consumo em watts, memória, controladora RAID, discos físicos e virtuais e bateria da controladora (`idrac*`).
- **iDRAC automático.** Em servidor Dell físico, o instalador lê o IP do iDRAC sem senha (Windows: driver IPMI ou racadm; Linux: ipmitool), sugere o modo Servidor + Collector, marca SNMP e já traz o iDRAC na lista de equipamentos. O técnico só informa a credencial SNMP do iDRAC. No modo silencioso o iDRAC continua dependendo de `-SnmpTarget`.
- **Tipo sugerido.** Escolher o fabricante já sugere o tipo do equipamento (`storage` para NAS, `servidor` para iDRAC, `firewall` e `switch` onde se aplica). `servidor` entrou na lista de tipos SNMP.

## 2026-10-06

### Instaladores Windows 2.22.0 e Linux 2.12.0, Coleta Complementar 1.5.0

- **Virtualização.** Módulo `virtualizacao` da Coleta Complementar: hosts, VMs, armazenamento, snapshots e cluster, com as mesmas métricas (`nextec_hipervisor_*` e `nextec_vm_*`) para Hyper-V, Proxmox VE, KVM/libvirt, VMware ESXi/vCenter e XCP-ng.
- **Local, sem senha.** No Windows, o Hyper-V marcado em Recursos liga a coleta local (VMs, checkpoints, replicação e volumes). No Linux, Proxmox VE (`pvesh`) e KVM/libvirt (`virsh`) são detectados e o item "Virtualização" já vem marcado.
- **Pela rede, usuário só leitura.** ESXi e vCenter (API SOAP), Proxmox (token de API com PVEAuditor) e XCP-ng (XAPI) são cadastrados como hipervisores: aba "Virtualização" na tela do Windows, perguntas no console e opção "Hipervisores (virtualização)" na manutenção dos dois instaladores.
- **Segredos fora do .ini.** Senha e token ficam em `segredos.ini` (Windows: só SYSTEM e Administradores; Linux: `/etc/coleta-complementar/segredos.ini`, 0600 root). Na alteração, segredo não redigitado continua o gravado; hipervisor removido sai do arquivo. Senha pode ter `;` e `#`.
- **Certificado.** Por padrão a conexão não confere o certificado (o de fábrica é autoassinado); continua cifrada. "Conferir certificado" liga a verificação por hipervisor.
- **Carga.** VMs e hosts a cada 120 s; snapshots, discos e saúde do ZFS a cada 30 min.
- **Verificar.** `-Acao verificar` (Windows) e `coleta-complementar.py verificar` (Linux) listam cada hipervisor com hosts, VMs e armazenamentos, ou o motivo da falha.

## 2026-10-05

### Instaladores Windows 2.21.0 e Linux 2.11.0, Coleta Complementar 1.4.0

- **Relógio no Windows.** O coletor `time` entra no perfil básico de todo servidor, inclusive controlador de domínio: hora do sistema e desvio em relação à fonte NTP (`windows_time_*`). Base do alerta "Relógio fora de sincronia".
- **Serviços no Linux.** Com systemd em execução, o Alloy liga o coletor `systemd` do node_exporter, só para unidades `.service`, e envia os estados `active` e `failed` (os únicos usados nos painéis e alertas). O textfile da Coleta Complementar continua como estava.
- **Speedtest no Windows pela Coleta.** O teste de velocidade passa a ser o módulo `velocidade` da Coleta Complementar, como no Linux, com as mesmas métricas `nextec_speedtest_*`. O teste roda em segundo plano, sem atrasar a medição dos links.
- **Speedtest antigo removido.** A atualização detecta a tarefa `NextecSpeedtest` (e um serviço `nextec-speedtest`, se houver), liga `[velocidade]` no .ini e remove a tarefa, o script e o `.prom` antigos depois que o Alloy sobe validado. Acaba o aviso "unexpected end of input stream" do Alloy, que vinha do `.prom` lido no meio da gravação.
- **Hora do último teste.** No Windows, `nextec_speedtest_last_run_timestamp_seconds` saía 3 horas atrasado (hora local tratada como UTC). Corrigido no módulo novo.
- **Painel NOC.** A Coleta passa a gravar `nextec_internet_estado_desde_segundos`, e a linha "Sem internet há" volta a mostrar a duração.
- **Coleta só para bancos ou velocidade.** Instalação nova instala a Coleta também quando não há internet marcada, mas há banco ou Speedtest. Antes ela só entrava com a internet ligada.

### Instaladores Windows 2.20.0 e Linux 2.10.0, Coleta Complementar 1.3.0

- **Bancos cobertos.** SQL Server, MySQL, MariaDB, PostgreSQL, Firebird, Oracle, SQL Anywhere (Domínio) e SQLite. Os três primeiros seguem com os coletores do Alloy; os demais (e o SQL Server no Linux) são medidos pela Coleta Complementar.
- **Sem driver e sem usuário no banco.** O módulo bancos lê processo, portas, conexões TCP e arquivos: no ar, conexões, memória, tempo ligado e tamanho de cada base (`nextec_banco_*`). Requisições, cache e deadlocks desses motores ficam vazios no painel, porque exigem SQL.
- **Detecção.** Firebird, Oracle e SQL Anywhere são detectados e aparecem marcados em Recursos. Desmarcar tira o motor da coleta.
- **SQLite.** Campo "Bases SQLite (opcional)" em Recursos (Windows) e pergunta no Linux: caminhos completos, curinga aceito, separados por vírgula.
- **Coleta só para bancos.** A Coleta Complementar é instalada também quando há banco a medir, sem internet ou links marcados. Nesse caso o .ini sai com `[internet] ativo = nao`.
- **Painel único.** "Nextec | Banco de dados" converte as métricas de todos os motores para os mesmos indicadores.
- **Manutenção.** Em "Coletas ligadas" aparecem os bancos medidos pela Coleta (Windows).
- **Limitação no Linux.** O serviço roda com `ProtectHome=true`: base SQLite dentro de `/home` não é lida.

### Instalador Linux 2.9.0

- **Banimentos do fail2ban nos logs.** Com os logs do sistema ligados e o fail2ban instalado (`/var/log/fail2ban.log` presente), a configuração passa a enviar banimentos, desbanimentos, avisos e erros do fail2ban, com `unit="fail2ban.service"` e o rótulo `nivel`. As linhas "Found" de cada tentativa ficam de fora, porque o SSH já manda as tentativas.
- Antes, essa coleta só existia quando acrescentada à mão no `config.alloy`, e a atualização automática a removia ao regravar a configuração.
- Se o fail2ban for instalado depois, a coleta entra na próxima atualização ou reinstalação.

## 2026-10-04

### Instaladores Windows 2.19.1 e Linux 2.8.1

- **Fabricantes SNMP em ordem alfabética** na tela e no console: Cisco, FortiGate, HP / Aruba, Intelbras, MikroTik, pfSense, SonicWall, TP-Link e Ubiquiti. No Linux, "Outro" continua por último. No Windows, FortiGate e MikroTik passam a ter a grafia do fabricante.

### Instalador Windows 2.19.0

- **Instalação existente na tela.** Com área de trabalho, rodar o instalador num servidor que já tem o monitoramento abre uma janela com o estado de cada parte (versões, Alloy, Coleta Complementar, atualizador, coletas ligadas) e as opções: Ver e alterar, Reconfigurar do zero, Atualizar o Grafana Alloy, Validar e reiniciar. Sem área de trabalho, segue o menu do console.
- **Ver e alterar preenchido.** As abas abrem com a configuração instalada: identificação, função, recursos marcados, links, alvos de conectividade, equipamentos SNMP com a credencial (mascarada), exporters e credenciais do NOC. Ao aplicar, a configuração é regravada, validada e o serviço reiniciado, com o andamento na janela.
- **Credencial SNMP preservada.** Credencial que a tela não representa (formato fora do padrão do instalador) fica como está e aparece como "atual (mantida)". Equipamento de fabricante fora do catálogo continua com o módulo que já tinha.

### Instaladores Windows 2.18.0 e Linux 2.8.0, módulos SNMP

- **Novos fabricantes no SNMP.** Ubiquiti, Cisco, HP / Aruba, TP-Link e Intelbras entram na lista, com módulo próprio em `Alloy/snmp/` gerado pelo `gerar_modulos.py`. Todos coletam equipamento, tempo ligado e interfaces; o que cada um traz a mais está no `Alloy/snmp/README.md`.
- **Ubiquiti.** CPU e memória (HOST-RESOURCES e UCD-SNMP) e, no access point UniFi, clientes conectados por SSID.
- **Cisco.** CPU, memória (pools antigos e IOS-XE), temperatura, ventoinhas e fontes.
- **HP / Aruba.** CPU e memória das linhas ProCurve/ArubaOS-Switch e Comware (1920, 1950, 5130), mais temperatura no Comware.
- **TP-Link.** CPU e memória dos switches JetStream e Omada.
- **Intelbras.** Só o padrão (equipamento, interfaces e HOST-RESOURCES quando publicada), porque a linha usa firmwares de origens diferentes.

### Instalador Windows 2.17.2

- **Correção.** Na 2.17.1 a tela de instalação não abria: o ícone da janela era lido antes de ser carregado e o modo estrito do PowerShell interrompia o instalador com "A variável '$script:GuiIconeJanela' não pode ser recuperada".

### Instalador Windows 2.17.1

- **Ícone da janela.** A tela de instalação, a janela de andamento e a janela do equipamento SNMP mostram o emblema da Nextec na barra de título e na barra de tarefas, no lugar do ícone do PowerShell.

### Instalador Windows 2.17.0

- **Campos obrigatórios marcados.** Asterisco vermelho no rótulo (Cliente, Nome do host, Local, Destino, credencial do NOC) e no título das colunas obrigatórias das grades, com a legenda "* campo obrigatório" em cada aba.
- **Recursos.** O perfil básico abre recolhido. Ao lado do intervalo do Speedtest aparece a recomendação (30 min) e o aviso fica vermelho abaixo de 15 min.
- **Links de internet.** Velocidade em Mbps (500, 1000 ou 600/300). Função com inicial maiúscula: Principal, Reserva e SD-WAN.
- **Conectividade.** Os seis testes ficam numerados do mais simples ao mais completo: 1 Ping, 2 TCP, 3 DNS, 4 HTTP, 5 HTTPS com certificado, 6 Conteúdo. A mesma ordem vale no console.
- **SNMP.** O equipamento é cadastrado numa janela só: nome, endereço, fabricante, tipo e credencial, mostrando apenas os campos da versão escolhida (v2c ou v3). Editar e remover pela lista. Fabricante fora da lista traz o aviso para solicitar a inclusão ao NOC.
- **Exporters.** A árvore mostra só o nome do serviço (Redis, Nginx, Elasticsearch...), sem porta. A aba traz o passo a passo para cadastrar outro serviço com métricas Prometheus.
- **Andamento na própria tela.** Depois de confirmar, o console fica escondido e uma janela com o mesmo cabeçalho mostra o log em tempo real, com o download em porcentagem. No fim aparece "Simulação concluída" ou o resultado da instalação, e a janela só fecha quando o técnico clica em Fechar.
- **Telas com zoom.** No PowerShell 7, com a tela em 125% ou 150%, os rótulos saíam cortados (texto ampliado e layout não). Agora a tela inteira acompanha a escala.

### Instalador Linux 2.7.0

- **Conectividade.** Seis testes, na mesma ordem do Windows (Ping, TCP, DNS, HTTP, HTTPS com certificado e Conteúdo). O blackbox.yml passa a ter os módulos `http_2xx_ssl`, `http_2xx_content` e `dns_udp`, e o endereço é conferido conforme o teste (TCP pede host:porta).
- **Obrigatórios.** Pergunta obrigatória sai com asterisco vermelho, com a legenda na identificação.
- **Links.** Velocidade em Mbps e Função com inicial maiúscula (Principal, Reserva, SD-WAN).
- **Speedtest.** A recomendação de 30 minutos aparece no checklist e na pergunta.
- **Exporters.** Catálogo pelo nome do serviço e passo a passo para outro serviço com métricas Prometheus.
- **SNMP.** Aviso para solicitar ao NOC fabricante que não está na lista.

### Instalador Windows 2.16.2

- **Logo na tela de instalação.** O cabeçalho da janela mostra a logo da Nextec (versão clara), embutida no script para continuar funcionando pelo comando direto do GitHub. Se a imagem não carregar, a tela abre sem ela.

### Instalador Windows 2.16.1

- **Execução direta do GitHub.** O comando `& ([scriptblock]::Create((irm <url>)))` falhava com `Unexpected attribute 'CmdletBinding'` desde a 2.15.4. O arquivo tem BOM (necessário para os acentos no Windows PowerShell 5.1), o `irm` entrega esse BOM como primeiro caractere e o PowerShell não o trata como espaço, então o `param()` deixava de ser a primeira instrução. O comando correto remove o BOM antes de montar o scriptblock:

  ```powershell
  $u = "https://raw.githubusercontent.com/Sou-Nextec/Scripts/main/Alloy/install-nextec-monitoring-windows-v2.ps1"
  & ([scriptblock]::Create((irm $u).TrimStart([char]0xFEFF)))
  ```

  Parâmetros vão no fim (`-Simular`, `-Console`, etc.). O `irm ... | iex` tinha o mesmo problema e foi substituído por esse comando na documentação.
- **Perfil básico visível na tela Recursos.** CPU, memória, discos, rede, uptime e serviços do Windows aparecem no topo da árvore, marcados e em cinza, sem a opção de desmarcar. Antes eram só citados no texto acima da árvore. O que é coletado não mudou.

### Instalador Windows 2.16.0

- **Tela de instalação.** Com área de trabalho, o instalador abre uma janela com abas: identificação, recursos, links de internet, conectividade, SNMP, exporters, credenciais e resumo. Cada aba confere os campos ao avançar (cliente, endereços, velocidade, host:porta, credencial SNMP) e mostra o erro no rodapé. A instalação em si continua a mesma do console, com o andamento na janela do PowerShell.
- **Quando a tela não abre.** RMM e tarefas como SYSTEM, sessão sem área de trabalho, Server Core, `-Silent`, `-Atualizar` e `-Console` seguem no console, como antes.
- **Exporters em árvore na tela.** Marcar um exporter já traz o endereço padrão; "Outro endpoint" abre uma linha livre.
- **Credencial SNMP na tela.** Botão "Definir..." por equipamento, com v2c ou v3 (authPriv ou authNoPriv). Senha não aparece na tela nem no resumo.
- **Simulação.** `-Simular` abre as telas e mostra o resumo sem instalar nada e sem pedir Administrador. As respostas, sem senha, ficam em `%TEMP%\nextec-simulacao.json`. Serve para treinar e para conferir antes de ir ao cliente.
- **SNMP.** SonicWall entra no catálogo. Baixar de novo um fabricante atualiza o módulo dele no snmp.yml (antes o antigo ficava). Com mais de um fabricante no arquivo, o técnico escolhe qual vale para o equipamento; antes o equipamento recebia os módulos de todos.
- **Menu de instalação existente igual ao Linux.** Mostra o pacote Nextec aplicado pelo atualizador e as coletas ligadas. Ao ligar logs ou a Coleta num host sem credencial do Loki, pede só a do Loki (antes pedia de novo a do remote_write).

### Instalador Linux 2.6.0

- **SNMP por fabricante.** O técnico escolhe FortiGate, SonicWall, pfSense ou MikroTik e o instalador baixa o módulo homologado do repositório, como no Windows. Sem acesso ao GitHub, aceita o arquivo local. "Outro" usa um snmp.yml próprio.
- **Credencial SNMP separada.** Community ou usuário SNMPv3 são perguntados na instalação, sem aparecer na tela, e ficam só em `/etc/alloy/snmp-auth.yml`. O `snmp.yml` guarda só os módulos e junta os fabricantes do mesmo servidor.
- **Instalação antiga.** O snmp.yml com módulo e credencial juntos é separado sozinho na próxima alteração. Sem alteração, continua funcionando como está.
- **Conferência antes de aplicar.** Equipamento com módulo ou credencial que não existe para o instalador, em vez de subir sem coletar.
- **Nome do equipamento.** Hífen e ponto viram sublinhado: o nome é rótulo no config.alloy, e "fw-matriz" quebrava a validação.
- **Intervalo do SNMP.** Coleta a cada 120 s com 60 s de limite, igual ao Windows. Walk em equipamento de entrada passa de 30 s.
- **Exporters em árvore.** "Exporters adicionais" abre no próprio checklist com o catálogo (Redis, Nginx, Apache, RabbitMQ, Elasticsearch, MongoDB, NVIDIA DCGM e outro endpoint). Depois o instalador pergunta só o endereço dos marcados, com o padrão pronto. Na alteração, desmarcar tira o exporter e os que continuam marcados não são perguntados de novo.

### Módulos SNMP (`snmp/`)

- **SonicWall.** Módulo novo: CPU, memória, conexões, interfaces e firmware.
- **FortiGate.** Ganhou interfaces com nome, tráfego de 64 bits, erros e velocidade, túneis IPsec, usuários da VPN SSL e versão do FortiOS. A taxa de sessões lia o OID errado.
- **MikroTik.** CPU e memória passam a vir da HOST-RESOURCES-MIB: o OID usado antes era o do firmware. Ganhou as mesmas métricas de interface.
- **Gerador.** `gerar_modulos.py` gera os três arquivos com os nomes que o painel Nextec | Firewall usa. Instruções em `snmp/README.md`.
- O instalador Windows baixa os mesmos arquivos quando o fabricante ainda não está instalado no host. O SonicWall entra no catálogo do Windows na próxima versão dele.

## 2026-10-03

### Repositório

- **Validação automática (GitHub Actions).** Todo push e pull request confere:
  - sintaxe e ShellCheck do Bash;
  - compilação e nomes indefinidos do Python;
  - sintaxe do PowerShell no 7 e no Windows PowerShell 5.1, com PSScriptAnalyzer;
  - UTF-8, BOM dos `.ps1` com acento e versões desta tabela contra os scripts.

### Instalador Linux 2.5.0

- **Instalação existente.** Rodar o instalador num servidor que já tem o Alloy abre um menu de manutenção. O menu mostra:
  - a versão do instalador e a versão que fez a instalação atual;
  - as versões do Alloy, da Coleta e do atualizador;
  - as coletas que estão ligadas.
- **Opções do menu.** Ver e alterar a configuração, reconfigurar tudo, atualizar só o Alloy e validar e reiniciar. ENTER cancela.
- **Ver e alterar.** Parte das respostas gravadas. Permite mudar só uma parte:
  - identificação e recursos;
  - bancos, alvos de conectividade, SNMP, exporters e links;
  - credenciais e destino.

  As credenciais que não foram alteradas continuam como estão.
- **Credencial do Loki.** Quando logs ou eventos são ligados num servidor que ainda não tinha credencial do Loki, o instalador pede essa credencial antes de aplicar.
- **Modo somente coleta.** O modo `--somente-coleta` usa as respostas gravadas como padrão (ENTER mantém). Num servidor nesse modo, o instalador completo pergunta antes de instalar o Alloy por cima.
- **Coleta Complementar sem módulos.** Ela é desligada quando nenhum módulo fica ativo.
- **Horário do atualizador.** Passa a rodar entre 01h e 05h no horário de Brasília, mesmo em servidor com outro fuso (o timer usa `America/Sao_Paulo`, no systemd 235 ou mais novo).
- **Banner.** Mostra a versão do instalador.
- **Correção SNMP.** O tipo "ups" era gravado como "storage".

### Instalador Linux 2.5.4

- **Exporters adicionais com saída.** A lista ganhou a opção "Voltar, sem adicionar exporter", que é o padrão do ENTER. Quem marcou o item por engano sai sem cadastrar nada, e o item fica desligado.
- **Mais respostas prontas.** A criticidade vem com "alto" e o modo com "Servidor monitorado", iguais ao Windows: basta ENTER.

### Instalador Windows 2.15.4

- **Acentos no teste de velocidade.** O nome do servidor da Ookla chegava quebrado ao NOC ("Claro M├│vel"). A saída do Speedtest passa a ser lida como UTF-8, e o script da tarefa agendada é gravado com BOM.

### Instaladores Linux 2.5.3 e Windows 2.15.3

- **Destino.** Aparece uma vez só, no topo. A pergunta passa a ser "Destino do monitoramento" (ENTER mantém, D altera).
- **Arquivos pequenos.** O tamanho aparece em KB, não "0,0 MB".

### Instaladores Linux 2.5.2 e Windows 2.15.2

- **Quantos links.** O instalador pergunta "Quantos links de internet este local tem?", com 1 como padrão. A pergunta substitui o item "Links de internet" do checklist e a pergunta "tem mais de um link?".
- **Velocidade contratada.** Cada link tem a velocidade contratada, padronizada em Mbps. O técnico digita como quiser ("500", "500 Mega", "1 Giga", "1,5G", "600/300") e o instalador mostra como ficou registrada.
- **Destinos de teste prontos.** São três por link, de provedores diferentes, e não se repetem entre links. O técnico só digita se quiser trocar.
- **Telefone de suporte.** A pergunta saiu.
- **Função do link.** Só é perguntada quando o local tem mais de um link.

### Coleta Complementar 1.2.0

- **IP público de cada link.** A Coleta aprende o IP sozinha quando só aquele link está no ar. Ele aparece em `nextec_link_info` sem precisar ser informado na instalação.
- **Métrica nova.** `nextec_link_velocidade_contratada_mbps{link, sentido}` traz a velocidade contratada para comparar com o teste de velocidade.

### Instaladores Linux 2.5.1 e Windows 2.15.1

- **Cadastro de links.** Primeiro pergunta quantos links o local tem e passa por um de cada vez.
- **Perguntas por link.** Só operadora, tipo (lista), função (principal, reserva ou SD-WAN) e telefone de suporte.
- **Nome do link.** Sai da operadora e do tipo (ex.: "UAU Fibra"); a pergunta do nome saiu.
- **IP público.** É detectado e só confirmado para o link principal. Nos demais, a Coleta aprende sozinha.
- **Destino de teste.** Só é pedido com mais de um link, já sugerindo um destino diferente por link.
- **Opções avançadas.** Gateway da operadora, IP de origem e firewall ficam nelas (padrão: não).
- **Windows: links.** "Este local tem mais de um link?" passa a ter "não" como padrão. Antes, ENTER levava ao cadastro de links mesmo com um link só.
- **Windows: console.** Fundo preto durante a instalação; o azul do PowerShell apagava as cores. As cores originais voltam no fim.

### Instalador Windows 2.15.0

- **Saída.** Segue a mesma hierarquia visual do Linux:
  - logotipo e versão no topo;
  - etapas com barra e linha;
  - símbolos de status;
  - menus com o padrão marcado;
  - resumo com sim/não coloridos;
  - quadro final.
- **Downloads com porcentagem na mesma linha.** Vale para o Alloy, o Speedtest, a Coleta, o atualizador e o snmp.yml. O download não sai do HTTPS.
- **Correção na elevação.** Ao reabrir como Administrador, as variáveis `NEXTEC_COLETA_URL` e `NEXTEC_ATUALIZADOR_URL` passam para a nova sessão. Antes, a sessão elevada perdia a URL da branch de teste e baixava da `main`.
- **"Ver e alterar".** Instala o atualizador e, mesmo sem outra alteração, grava quando falta componente.
- **Status da instalação.** Mostra cliente, host e estado do Alloy em português. A versão do Alloy aparece só com os números.

### Instalador Windows 2.14.1

- O menu de instalação existente mostra:
  - a versão do instalador;
  - a versão que gerou o `config.alloy` atual;
  - as versões da Coleta e do atualizador.

### Atualizador automático 1.0.0

- Primeira versão. As máquinas aplicam sozinhas as versões publicadas pela Nextec. Para cada versão, o atualizador:
  - confere a assinatura do manifesto (RSA 4096);
  - confere o SHA-256 de cada arquivo;
  - libera a versão em ondas (0, 1 e 2);
  - volta à versão anterior automaticamente quando algo falha.
- Para publicar, use `publicar-versao.py` (`gerar-chave`, `publicar`, `aprovar`, `renovar`, `pausar`, `retomar`, `verificar`). Detalhes em `atualizador/README.md`.
- Chave pública da Nextec gravada nos dois atualizadores.

### Instalador Linux 2.4.0 e Windows 2.14.0

- **Respostas gravadas.** O instalador grava as respostas, sem senha: no Linux em `/etc/nextec/instalacao.conf`, no Windows no cabeçalho do `config.alloy`.
- **Modo de atualização.** Novo modo sem perguntas: `--atualizar` no Linux, `-Atualizar` no Windows. É o modo usado pelo atualizador.
- **Alloy fixado.** A versão do Alloy passa a ser a definida pela Nextec. No Linux, o binário é conferido pelo SHA-256 do release.
- **Permissões no Windows.** Pastas executadas como SYSTEM ficam com ACL restrita: o usuário comum só lê.

### Coleta Complementar 1.1.0

- **Módulo de acessos.** Registra os logins no servidor com a origem:
  - Linux: SSH, sudo, su e console;
  - Windows: console, RDP e credencial em cache;
  - `docker exec`, inclusive quem entrou pelo SSH.
- **Alerta crítico.** Para root, Administrador (RID 500) ou usuário privilegiado vindo de uma origem pública nova.
- **Resumo fora do horário.** Acesso privilegiado fora do horário comercial (seg a sex 07h às 19h, sáb 07h às 14h) entra num resumo.

### Instaladores (vários ajustes do dia)

- Resumo final com hierarquia visual; job próprio da Coleta no Alloy; HOME do serviço para o Speedtest.
- Perguntas, opções e resumo com hierarquia visual; apt sem pergunta de conffile.
- `/etc/default/alloy` inválido é refeito, e as credenciais são gravadas com escape seguro.
- Todas as respostas são validadas: a pergunta se repete em vez de encerrar. Cliente com hífen ou acento é convertido para o padrão de labels.
- Linux 2.2.0: modo `--somente-coleta` e modelo para o Alloy central.

### Coleta Complementar 1.0.0, Linux 2.1.0 e Windows 2.12.0

- Primeira versão da Coleta Complementar:
  - internet (status, DNS, IP público e diagnóstico);
  - links (failover, gateway da operadora e causa das quedas);
  - estado e eventos do Docker;
  - teste de velocidade.
- A Coleta grava arquivos locais; quem envia ao NOC é o próprio Alloy.

## 2026-08-21

### Instalador Windows 2.6.0 a 2.11.0

- 2.11.0: corrige o registro da tarefa do Speedtest (HRESULT 0x80041318).
- 2.10.0: falha num item opcional não desfaz a instalação.
- 2.9.0: intervalo de sondagem configurável; o Speedtest roda no mínimo a cada 5 minutos.
- 2.7.0: Internet e Exporters sempre aparecem no menu de reconfiguração.
- 2.6.0: elevação automática para administrador e correções críticas.

## 2026-08-14

- snmp.yml homologados por fabricante; instalador 2.4.0 com download por fabricante.
- Primeira versão dos scripts de instalação do monitoramento (Alloy).
