# Espelho do instalador do monitoramento

Serve em `https://noc.nex.tec.br/instalador/` o que as máquinas dos clientes baixam. O cliente libera só `noc.nex.tec.br` (TCP 443) e o código continua num repositório privado.

| Arquivo | Para quê |
| --- | --- |
| `docker-compose.yml` | Container `instalador_nextec` (nginx sem privilégio, somente leitura, rede `proxy_nextec`, sem porta publicada). Vai em `/opt/stacks/app01/instalador/` na NXT-SRV-APP01. |
| `nginx.conf` | Rotas do espelho (cache e tipos). Fica ao lado do compose. |
| `npm-advanced.conf` | O que está na aba Advanced do host `noc.nex.tec.br` no Nginx Proxy Manager. |

O conteúdo vem de `Alloy/atualizador/espelho.py` (ver o cabeçalho dele) e de `Alloy/atualizador/publicar-versao.py`.

Ordem de uma publicação: `espelho.py arquivos --commit SHA`, `espelho.py alloy --versao X --anterior Y`, `publicar-versao.py publicar ...`, commit e push, `espelho.py main`, `espelho.py verificar`.