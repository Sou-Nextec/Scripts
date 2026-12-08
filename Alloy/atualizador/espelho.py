#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Espelho do instalador do monitoramento Nextec (https://noc.nex.tec.br/instalador).

Roda NO COMPUTADOR DE QUEM PUBLICA, dentro do repositório Scripts, e envia por
SSH o que as máquinas dos clientes baixam, para o cliente precisar liberar só
o noc.nex.tec.br (443) e não o GitHub. A central serve a pasta em somente
leitura (container instalador_nextec, ver Alloy/central/espelho/).

Comandos:

  arquivos --commit SHA
      Envia a árvore Alloy/ daquele commit para /arquivos/SHA/. É o que o
      manifesto assinado referencia. Pasta de commit nunca é reescrita.

  main
      Envia a árvore Alloy/ de origin/main para /main/ (troca atômica). É onde
      as máquinas novas leem instalador, manifesto, assinatura e pausa.

  alloy --versao 1.22.0 [--anterior 1.20.1] [--sem-latest]
      Baixa do GitHub, NO SERVIDOR, os binários do Alloy daquela versão,
      confere o SHA-256 contra o SHA256SUMS da Grafana e grava em
      /alloy/v1.22.0/. A versão passa a ser também /alloy/latest/. A
      --anterior (só instalador do Windows) serve a volta automática.

  verificar [--rapido]
      Baixa pelo espelho público cada arquivo do manifesto atual e confere o
      SHA-256 (com --rapido, só confere que existe).

Requisitos: Python 3.7+, git e ssh no PATH. O servidor é o da central
(--ssh, padrão app01-novo, o apelido do ~/.ssh/config).
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request

ESPELHO_PADRAO = "https://noc.nex.tec.br/instalador"
SSH_PADRAO = "app01-novo"
DESTINO_PADRAO = "/srv/instalador"
RAMO = "main"
RE_COMMIT = re.compile(r"^[0-9a-f]{40}$")
RE_VERSAO = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
ALLOY_WINDOWS = "alloy-installer-windows-amd64.exe"
ALLOY_LINUX = {"amd64": "alloy-linux-amd64.zip", "arm64": "alloy-linux-arm64.zip"}
PASTA_ATUALIZADOR = "Alloy/atualizador"
ARQUIVOS_CONTROLE = ("manifesto.json", "manifesto.json.sig", "pausa.json")


class ErroEspelho(Exception):
    """Falha ao falar com o espelho (ssh, rede)."""


def falhar(msg):
    print("ERRO: " + msg, file=sys.stderr)
    sys.exit(1)


# ---------------------------------------------------------------------------
# Endereços (usados também pelo publicar-versao.py)
# ---------------------------------------------------------------------------

def url_arquivo(espelho, commit, caminho):
    return "{}/arquivos/{}/{}".format(espelho.rstrip("/"), commit, caminho)


def url_alloy(espelho, versao, nome):
    return "{}/alloy/v{}/{}".format(espelho.rstrip("/"), versao, nome)


def url_main(espelho, caminho):
    return "{}/main/{}".format(espelho.rstrip("/"), caminho)


def coletar_urls(manifesto):
    """(rótulo, url, sha256) de tudo o que o manifesto manda baixar."""
    itens = []
    for sistema in ("linux", "windows"):
        secao = manifesto.get(sistema, {})
        for nome, dados in sorted(secao.get("arquivos", {}).items()):
            itens.append(("{}/{}".format(sistema, nome), dados["url"], dados["sha256"]))
    for arq, dados in sorted(manifesto.get("linux", {}).get("alloy_binario", {}).items()):
        itens.append(("linux/alloy_binario/" + arq, dados["url"], dados["sha256"]))
    for chave in ("alloy", "alloy_anterior"):
        dados = manifesto.get("windows", {}).get(chave)
        if isinstance(dados, dict) and dados.get("url"):
            itens.append(("windows/" + chave, dados["url"], dados["sha256"]))
    return itens


def e_binario_alloy(url):
    return "/alloy/" in url


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------

def ssh_base(ssh):
    return ["ssh", "-o", "BatchMode=yes", ssh]


def ssh_rodar(ssh, remoto, entrada=None):
    proc = subprocess.run(ssh_base(ssh) + [remoto], input=entrada, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=False)
    if proc.returncode != 0:
        raise ErroEspelho("ssh falhou: {}\n{}".format(remoto[:200], proc.stderr.decode("utf-8", "replace")))
    return proc.stdout.decode("utf-8", "replace")


def enviar_arvore(ref, remoto, ssh, trocar):
    """git archive de Alloy/ em ref, extraído em remoto (pasta nova e troca)."""
    novo = remoto + ".novo"
    antigo = remoto + ".antigo"
    if trocar:
        comando = ("set -e; rm -rf '{n}' '{a}'; mkdir -p '{n}'; tar -x -m --no-same-owner -C '{n}'; "
                   "if [ -e '{r}' ]; then mv '{r}' '{a}'; fi; mv '{n}' '{r}'; rm -rf '{a}'").format(n=novo, a=antigo, r=remoto)
    else:
        comando = ("set -e; if [ -e '{r}' ]; then echo existe; cat >/dev/null; exit 0; fi; "
                   "rm -rf '{n}'; mkdir -p '{n}'; tar -x -m --no-same-owner -C '{n}'; mv '{n}' '{r}'").format(n=novo, r=remoto)
    git = subprocess.Popen(["git", "archive", "--format=tar", ref, "Alloy"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    envio = subprocess.Popen(ssh_base(ssh) + [comando], stdin=git.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    git.stdout.close()
    saida, erro = envio.communicate()
    erro_git = git.stderr.read().decode("utf-8", "replace")
    git.stderr.close()
    git.wait()
    if git.returncode != 0:
        raise ErroEspelho("git archive falhou: " + erro_git)
    if envio.returncode != 0:
        raise ErroEspelho("envio falhou: " + erro.decode("utf-8", "replace"))
    return saida.decode("utf-8", "replace").strip()


def sincronizar_controle(ssh, destino, pasta_local):
    """Põe manifesto, assinatura e pausa do espelho iguais aos da pasta de trabalho.

    Faz a pausa, a retomada e a aprovação valerem na hora no espelho, sem
    esperar o push. Arquivo que não existe mais na pasta (pausa removida) é
    apagado no espelho. Devolve o que foi enviado e o que foi apagado.
    """
    pasta = "{}/main/{}".format(destino, PASTA_ATUALIZADOR)
    feitos = []
    ssh_rodar(ssh, "mkdir -p '{}'".format(pasta))
    for nome in ARQUIVOS_CONTROLE:
        caminho = os.path.join(pasta_local, nome)
        if os.path.isfile(caminho):
            with open(caminho, "rb") as f:
                dados = f.read()
            ssh_rodar(ssh, "set -e; cat > '{p}/.{n}.tmp'; mv -f '{p}/.{n}.tmp' '{p}/{n}'".format(p=pasta, n=nome), entrada=dados)
            feitos.append(nome)
        else:
            ssh_rodar(ssh, "rm -f '{}/{}'".format(pasta, nome))
            feitos.append(nome + " (removido)")
    return feitos


def script_alloy(destino, versao, nomes, latest):
    """Script remoto que baixa, confere o SHA-256 e (opcional) atualiza o latest."""
    if not RE_VERSAO.match(versao):
        falhar("versão do Alloy inválida: " + versao)
    linhas = [
        "set -euo pipefail",
        "D='{}/alloy/v{}'".format(destino, versao),
        "mkdir -p \"$D\"; cd \"$D\"",
        "curl -fsSL --retry 3 -o SHA256SUMS 'https://github.com/grafana/alloy/releases/download/v{}/SHA256SUMS'".format(versao),
    ]
    for nome in nomes:
        linhas += [
            "if [ ! -s '{n}' ]; then curl -fL --retry 3 -o '{n}.tmp' 'https://github.com/grafana/alloy/releases/download/v{v}/{n}' && mv '{n}.tmp' '{n}'; fi".format(n=nome, v=versao),
            "grep -E '[ *]{n}$' SHA256SUMS | sed 's/ \\*/  /' | sha256sum -c --quiet - || {{ echo 'SHA-256 de {n} NAO confere' >&2; rm -f '{n}'; exit 1; }}".format(n=nome),
        ]
    if latest:
        linhas += [
            "L='{}/alloy/latest'".format(destino),
            "mkdir -p \"$L\"",
        ]
        for nome in nomes:
            linhas.append("cp -f '{n}' \"$L/{n}.tmp\" && mv -f \"$L/{n}.tmp\" \"$L/{n}\"".format(n=nome))
    linhas.append("echo ok " + versao)
    return "\n".join(linhas) + "\n"


# ---------------------------------------------------------------------------
# Comandos
# ---------------------------------------------------------------------------

def exigir_repositorio():
    if not os.path.isdir("Alloy") or not os.path.isdir(".git"):
        falhar("rode este comando na raiz do repositório Scripts.")


def cmd_arquivos(args):
    exigir_repositorio()
    commit = subprocess.run(["git", "rev-parse", args.commit], stdout=subprocess.PIPE, check=False).stdout.decode().strip()
    if not RE_COMMIT.match(commit):
        falhar("commit inválido.")
    resultado = enviar_arvore(commit, "{}/arquivos/{}".format(args.destino, commit), args.ssh, trocar=False)
    print("Arquivos do commit {}: {}".format(commit[:10], "já estavam no espelho" if resultado == "existe" else "enviados"))


def cmd_main(args):
    exigir_repositorio()
    subprocess.run(["git", "fetch", "--quiet", "origin", RAMO], check=True)
    enviar_arvore("origin/" + RAMO, "{}/main".format(args.destino), args.ssh, trocar=True)
    print("Cópia da main enviada ao espelho.")


def cmd_alloy(args):
    nomes = [ALLOY_WINDOWS] + [ALLOY_LINUX[a] for a in sorted(ALLOY_LINUX)]
    print(ssh_rodar(args.ssh, "bash -s", entrada=script_alloy(args.destino, args.versao, nomes, not args.sem_latest).encode("utf-8")).strip())
    if args.anterior:
        print(ssh_rodar(args.ssh, "bash -s", entrada=script_alloy(args.destino, args.anterior, [ALLOY_WINDOWS], False).encode("utf-8")).strip())


def baixar_http(url, so_cabecalho=False):
    req = urllib.request.Request(url, method="HEAD" if so_cabecalho else "GET", headers={"Cache-Control": "no-cache", "User-Agent": "nextec-espelho/1"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        if so_cabecalho:
            return int(resp.headers.get("Content-Length") or 0)
        return resp.read()


def conferir_urls(itens, rapido, grandes_so_cabecalho=False):
    """Lista de problemas (vazia se o espelho entrega tudo certo).

    rapido: só confere que cada arquivo existe. grandes_so_cabecalho: faz isso
    apenas com os binários do Alloy (100 MB ou mais) e baixa o resto inteiro.
    """
    problemas = []
    for rotulo, url, sha in itens:
        try:
            if rapido or (grandes_so_cabecalho and e_binario_alloy(url)):
                if baixar_http(url, True) <= 0:
                    problemas.append("{}: resposta vazia".format(rotulo))
                continue
            if baixar_http_hash(url) != sha.lower():
                problemas.append("{}: SHA-256 diferente do manifesto".format(rotulo))
        except Exception as erro:  # rede, 404, certificado
            problemas.append("{}: {}".format(rotulo, erro))
    return problemas


def baixar_http_hash(url):
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers={"Cache-Control": "no-cache", "User-Agent": "nextec-espelho/1"})
    with urllib.request.urlopen(req, timeout=600) as resp:
        while True:
            bloco = resp.read(1024 * 1024)
            if not bloco:
                break
            h.update(bloco)
    return h.hexdigest()


def cmd_verificar(args):
    caminho = os.path.join("Alloy", "atualizador", "manifesto.json")
    if not os.path.isfile(caminho):
        falhar("sem manifesto local. Rode na raiz do repositório Scripts.")
    with open(caminho, "rb") as f:
        manifesto = json.loads(f.read().decode("utf-8"))
    itens = coletar_urls(manifesto)
    problemas = conferir_urls(itens, args.rapido)
    for p in problemas:
        print("FALHA " + p)
    if problemas:
        falhar("o espelho não entrega tudo o que o manifesto manda baixar.")
    print("Espelho confere: {} arquivos do manifesto {}.".format(len(itens), manifesto.get("versao")))


def main():
    p = argparse.ArgumentParser(description="Espelho do instalador do monitoramento Nextec")
    p.add_argument("--ssh", default=os.environ.get("NEXTEC_ESPELHO_SSH", SSH_PADRAO))
    p.add_argument("--destino", default=DESTINO_PADRAO)
    sub = p.add_subparsers(dest="comando", required=True)
    s = sub.add_parser("arquivos"); s.add_argument("--commit", required=True); s.set_defaults(f=cmd_arquivos)
    s = sub.add_parser("main"); s.set_defaults(f=cmd_main)
    s = sub.add_parser("alloy"); s.add_argument("--versao", required=True); s.add_argument("--anterior", default="")
    s.add_argument("--sem-latest", action="store_true"); s.set_defaults(f=cmd_alloy)
    s = sub.add_parser("verificar"); s.add_argument("--rapido", action="store_true"); s.set_defaults(f=cmd_verificar)
    args = p.parse_args()
    try:
        args.f(args)
    except ErroEspelho as erro:
        falhar(str(erro))


if __name__ == "__main__":
    main()