#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gera os alvos da sonda externa de sites da central Nextec.

Lê no Prometheus as sondas de site dos clientes marcadas com externo="sim"
(rótulos dominio, esquema e caminho opcional) e grava o arquivo lido pelo
discovery.file do Alloy central. O Alloy da central mede esses sites por fora,
com os mesmos rótulos (cliente, host, tipo, ambiente, criticidade) e
origem="blackbox_externo".

Também inclui duas sondas de controle (origem="controle_externo", sem rótulo
cliente) que dizem se a própria central está com internet. As regras de alerta
só confiam na sonda externa quando o controle está bom.

Segurança: só entram http e https, só nome de domínio (nunca IP) e só quando o
domínio resolve exclusivamente para endereços públicos.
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

CONSULTA = 'last_over_time(probe_success{externo="sim"}[15m])'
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


def resolver_publico(dominio):
    """True quando o domínio resolve e todos os endereços são públicos."""
    try:
        infos = socket.getaddrinfo(dominio, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    enderecos = {i[4][0] for i in infos}
    if not enderecos:
        return False
    for e in enderecos:
        try:
            if not ipaddress.ip_address(e.split("%")[0]).is_global:
                return False
        except ValueError:
            return False
    return True


def montar_alvo(rotulos, resolver=resolver_publico):
    """Converte os rótulos de uma sonda interna em um alvo externo.

    Devolve (alvo, None) ou (None, motivo).
    """
    cliente = rotulos.get("cliente", "")
    host = rotulos.get("host", "")
    dominio = rotulos.get("dominio", "").strip().lower()
    esquema = rotulos.get("esquema", "https").strip().lower() or "https"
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
    if not resolver(dominio):
        return None, "domínio não resolve para endereço público"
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


def montar_alvos(series, resolver=resolver_publico):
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
    return [r["metric"] for r in dados["data"]["result"]]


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
        series = consultar(args.prometheus)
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