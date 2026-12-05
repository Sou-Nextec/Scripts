#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gera os alvos da sonda externa de sites da central Nextec.

Lê no Prometheus as sondas de site dos clientes, fica com a configuração mais
recente de cada (cliente, host) e, das que estão marcadas com externo="sim"
(rótulos dominio, esquema, modulo e caminho opcional), grava o arquivo lido pelo
discovery.file do Alloy central. O Alloy da central mede esses sites por fora,
com os mesmos rótulos (cliente, host, tipo, ambiente, criticidade) e
origem="blackbox_externo".

Também inclui duas sondas de controle (origem="controle_externo", sem rótulo
cliente) que dizem se a própria central está com internet. As regras de alerta
só confiam na sonda externa quando o controle está bom.

Segurança: só entram http e https e só nome de domínio (nunca IP). O DNS é só um
filtro: o domínio que responde com endereço não público fica de fora, mas falha de
DNS (NXDOMAIN, timeout, servidor fora) NÃO tira o site da lista, porque é justamente
a falha que a sonda externa precisa registrar. Quem garante o destino é o
proxy-saida-publica.py, que o blackbox da central usa em todos os módulos: ele resolve
de novo na hora de conectar, em cada redirecionamento, e barra destino não público.
"""
import argparse
import ipaddress
import json
import os
import re
import socket
import sys
import tempfile
import urllib.parse
import urllib.request

# Hora da última amostra de cada sonda interna de site (opt-in ou não). A configuração
# atual de cada (cliente, host) é a de amostra mais recente; só então vale o externo="sim".
# Assim, quem desligou a medição por fora ou trocou endereço ou módulo não fica na lista
# pela série antiga, que ainda aparece na janela de 15 minutos.
CONSULTA = 'max_over_time(timestamp(probe_success{origem="blackbox",tipo="site",cliente=~".+"})[15m:15s])'
# Mesmos módulos HTTP dos instaladores: a sonda de fora mede igual à de dentro.
MODULOS_HTTP = ("http_2xx", "http_2xx_ssl", "http_2xx_content")
MODULO_PADRAO = "http_2xx"
MODULO_CONTROLE = "http_2xx"
ESQUEMAS = ("http", "https")
AMBIENTES = ("producao", "homologacao", "desenvolvimento", "teste", "backup")
CRITICIDADES = ("critico", "alto", "medio", "baixo")
SUFIXOS_INTERNOS = (
    ".local", ".lan", ".internal", ".intranet", ".corp", ".home",
    ".localdomain", ".test", ".invalid", ".example",
)
CONTROLES = (
    ("controle_google", "https://www.google.com"),
    ("controle_cloudflare", "https://www.cloudflare.com"),
)

RE_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
RE_DOMINIO = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
RE_CAMINHO = re.compile(r"^/(?!/)[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,200}(\?[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,200})?$")


# Mesma regra do proxy-saida-publica.py (um teste confere que as duas decidem igual).
REDES_V6_BLOQUEADAS = tuple(ipaddress.ip_network(r) for r in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"))


def endereco_publico(texto):
    """True só para endereço IP alcançável na internet pública."""
    try:
        ip = ipaddress.ip_address(str(texto).split("%")[0])
    except ValueError:
        return False
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif any(ip in rede for rede in REDES_V6_BLOQUEADAS):
            return False
    if ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_private:
        return False
    return ip.is_global


PUBLICO = "publico"
NAO_PUBLICO = "nao_publico"
INDISPONIVEL = "indisponivel"


def classificar_dns(dominio):
    """Classifica o que o DNS diz do domínio: PUBLICO, NAO_PUBLICO ou INDISPONIVEL.

    NAO_PUBLICO é só quando o DNS respondeu e algum endereço não é público. Sem resposta
    útil (NXDOMAIN, timeout, lista vazia) é INDISPONIVEL: o site continua na lista para a
    sonda externa tentar medir e registrar a falha. É só um filtro na hora de montar a lista;
    o destino de verdade é conferido pelo proxy-saida-publica.py na hora de conectar.
    """
    try:
        infos = socket.getaddrinfo(dominio, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return INDISPONIVEL
    enderecos = {i[4][0] for i in infos}
    if not enderecos:
        return INDISPONIVEL
    return PUBLICO if all(endereco_publico(e) for e in enderecos) else NAO_PUBLICO


def montar_alvo(rotulos, resolver=None):
    """Converte os rótulos de uma sonda interna em um alvo externo.

    Devolve (alvo, None) ou (None, motivo). O resolvedor devolve PUBLICO, NAO_PUBLICO ou
    INDISPONIVEL; só NAO_PUBLICO descarta.
    """
    resolver = resolver or classificar_dns
    cliente = rotulos.get("cliente", "")
    host = rotulos.get("host", "")
    dominio = rotulos.get("dominio", "").strip().lower()
    # Sem esquema o Blackbox do cliente testa em http: a sonda de fora faz igual.
    esquema = rotulos.get("esquema", "http").strip().lower() or "http"
    caminho = rotulos.get("caminho", "")
    modulo = rotulos.get("modulo", "").strip() or MODULO_PADRAO
    if not RE_SLUG.match(cliente):
        return None, "cliente inválido"
    if not RE_SLUG.match(host):
        return None, "host inválido"
    if esquema not in ESQUEMAS:
        return None, "esquema inválido"
    if not RE_DOMINIO.match(dominio):
        return None, "domínio inválido ou IP"
    if dominio.endswith(SUFIXOS_INTERNOS):
        return None, "domínio interno"
    if caminho and not RE_CAMINHO.match(caminho):
        return None, "caminho inválido"
    if modulo not in MODULOS_HTTP:
        return None, "módulo não é HTTP"
    if resolver(dominio) == NAO_PUBLICO:
        return None, "domínio resolve para endereço não público"
    ambiente = rotulos.get("ambiente", "producao")
    criticidade = rotulos.get("criticidade", "medio")
    alvo = {
        "url": "{}://{}{}".format(esquema, dominio, caminho),
        "modulo": modulo,
        "rotulos": {
            "cliente": cliente,
            "host": host,
            "servico": "blackbox",
            "tipo": "site",
            "ambiente": ambiente if ambiente in AMBIENTES else "producao",
            "os": "network",
            "origem": "blackbox_externo",
            "criticidade": criticidade if criticidade in CRITICIDADES else "medio",
            "local": "internet",
        },
    }
    return alvo, None


def selecionar_atuais(amostras):
    """Da lista de (rótulos, hora da última amostra), devolve os rótulos da configuração
    mais recente de cada (cliente, host) que está com externo="sim".

    Empate de hora: vale a que não pede medição por fora (o lado conservador).
    """
    atual = {}
    for rotulos, hora in amostras:
        chave = (rotulos.get("cliente", ""), rotulos.get("host", ""))
        ordem = (hora, rotulos.get("externo") != "sim")
        if chave not in atual or ordem > atual[chave][0]:
            atual[chave] = (ordem, rotulos)
    return [atual[k][1] for k in sorted(atual) if atual[k][1].get("externo") == "sim"]


def montar_alvos(series, resolver=None):
    """Monta a lista final de alvos (ordenada, sem duplicados) e os descartes."""
    alvos = {}
    descartes = []
    for rotulos in series:
        alvo, motivo = montar_alvo(rotulos, resolver)
        if alvo is None:
            descartes.append((rotulos.get("cliente", "?"), rotulos.get("host", "?"), motivo))
            continue
        alvos[(alvo["rotulos"]["cliente"], alvo["rotulos"]["host"])] = alvo
    lista = [alvos[k] for k in sorted(alvos)]
    nomes = {}
    for a in lista:
        nomes.setdefault("externo_" + a["rotulos"]["host"], []).append(a)
    for nome, grupo in nomes.items():
        for a in grupo:
            a["nome"] = nome if len(grupo) == 1 else "externo_{}_{}".format(
                a["rotulos"]["cliente"], a["rotulos"]["host"])
    return lista, descartes


def alvos_de_controle():
    saida = []
    for nome, url in CONTROLES:
        saida.append({
            "nome": nome,
            "url": url,
            "modulo": MODULO_CONTROLE,
            "rotulos": {
                "host": nome, "servico": "blackbox", "tipo": "site",
                "os": "network", "origem": "controle_externo", "local": "internet",
            },
        })
    return saida


def emitir_yaml(alvos):
    linhas = ["# Gerado por gerar-alvos-externos.py. Não editar à mão."]
    for a in alvos:
        linhas.append("- targets:")
        linhas.append("  - {}".format(json.dumps(a["url"])))
        linhas.append("  labels:")
        linhas.append("    name: {}".format(json.dumps(a["nome"])))
        linhas.append("    module: {}".format(json.dumps(a["modulo"])))
        for chave, valor in a["rotulos"].items():
            linhas.append("    {}: {}".format(chave, json.dumps(valor, ensure_ascii=False)))
    return "\n".join(linhas) + "\n"


def consultar(prometheus):
    url = prometheus.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode({"query": CONSULTA})
    with urllib.request.urlopen(url, timeout=20) as resp:
        dados = json.load(resp)
    if dados.get("status") != "success":
        raise RuntimeError("consulta recusada pelo Prometheus")
    return [(r["metric"], float(r["value"][1])) for r in dados["data"]["result"]]


def gravar_se_mudou(caminho, conteudo):
    """Grava de forma atômica. Devolve True quando o arquivo mudou."""
    try:
        with open(caminho, "r", encoding="utf-8") as f:
            if f.read() == conteudo:
                return False
    except FileNotFoundError:
        pass
    pasta = os.path.dirname(caminho) or "."
    os.makedirs(pasta, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=pasta, prefix=".sites-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(conteudo)
        os.chmod(tmp, 0o644)
        os.replace(tmp, caminho)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return True


def principal(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--prometheus", default="http://172.29.0.20:9090")
    ap.add_argument("--saida", default="/opt/monitoramento/aplicacoes/alloy/config/externos/sites.yml")
    ap.add_argument("--simular", action="store_true", help="mostra o resultado sem gravar")
    args = ap.parse_args(argv)
    try:
        series = selecionar_atuais(consultar(args.prometheus))
    except Exception as erro:  # mantém o arquivo atual se o Prometheus falhar
        print("ERRO: não consegui consultar o Prometheus: {}".format(erro), file=sys.stderr)
        return 2
    alvos, descartes = montar_alvos(series)
    for cliente, host, motivo in descartes:
        print("descartado {}/{}: {}".format(cliente, host, motivo), file=sys.stderr)
    conteudo = emitir_yaml(alvos + alvos_de_controle())
    if args.simular:
        sys.stdout.write(conteudo)
        return 0
    mudou = gravar_se_mudou(args.saida, conteudo)
    print("alvos externos: {} (controles: {}), {}".format(
        len(alvos), len(CONTROLES), "arquivo atualizado" if mudou else "sem mudança"))
    return 0


if __name__ == "__main__":
    sys.exit(principal())