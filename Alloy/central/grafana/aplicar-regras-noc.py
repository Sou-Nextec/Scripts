#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Aplica no Grafana do NOC as regras de alerta versionadas em regras/*.json.

Regras do monitoramento duplo de sites (Alloy 2.18.0 / Windows 2.32.0):
  nx-site-fora                    Alerta, só com a sonda interna e a externa fora (externa medindo e falhando, controle saudável)
  nx-site-inacessivel-so-dentro   Aviso, só a sonda interna fora
  nx-site-inacessivel-so-fora     Aviso, só a sonda externa fora
  nx-site-sem-sonda-externa       Aviso, site marcado para medir por fora sem medição da central
  nx-central-sem-sonda-externa    Aviso único, nenhum controle externo com sucesso recente (central sem internet para sondar)
  nx-servico-monitorado-fora      ajustada para ignorar o que é medido de fora
  nx-servico-monitorado-lento     ajustada para ignorar o que é medido de fora

Uso:
  GRAFANA_URL=https://noc.nex.tec.br GRAFANA_USER=... GRAFANA_PASSWORD=... \
      python aplicar-regras-noc.py              # só mostra o que faria
  ... python aplicar-regras-noc.py --aplicar    # grava no Grafana

Credencial só por variável de ambiente (Bitwarden: "NEXTEC - GRAFANA - Login grafana central"
ou GRAFANA_TOKEN). Nunca vai em arquivo nem em argumento. Cada regra é gravada por uid (PUT se existe,
POST se não existe), com X-Disable-Provenance; nunca se grava o grupo inteiro, porque regra omitida é apagada.
Atenção: atualizar regra que está disparando volta as instâncias dela para Pendente.
"""
import argparse
import base64
import glob
import json
import os
import sys
import urllib.error
import urllib.request

PASTA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "regras")
CAMPOS_OBRIGATORIOS = ("uid", "title", "folderUID", "ruleGroup", "condition", "data", "noDataState", "execErrState", "for")


def carregar_regras(pasta=PASTA):
    regras = []
    for caminho in sorted(glob.glob(os.path.join(pasta, "*.json"))):
        with open(caminho, encoding="utf-8") as arq:
            regra = json.load(arq)
        faltando = [c for c in CAMPOS_OBRIGATORIOS if c not in regra]
        if faltando:
            raise ValueError("%s sem os campos %s" % (os.path.basename(caminho), ", ".join(faltando)))
        if os.path.splitext(os.path.basename(caminho))[0] != regra["uid"]:
            raise ValueError("%s: o nome do arquivo tem que ser o uid (%s)" % (os.path.basename(caminho), regra["uid"]))
        regras.append(regra)
    return regras


def cabecalho_autenticacao(ambiente):
    token = ambiente.get("GRAFANA_TOKEN", "")
    if token:
        return {"Authorization": "Bearer " + token}
    usuario, senha = ambiente.get("GRAFANA_USER", ""), ambiente.get("GRAFANA_PASSWORD", "")
    if not usuario or not senha:
        raise SystemExit("Defina GRAFANA_TOKEN ou GRAFANA_USER e GRAFANA_PASSWORD no ambiente.")
    bruto = base64.b64encode(("%s:%s" % (usuario, senha)).encode("utf-8")).decode("ascii")
    return {"Authorization": "Basic " + bruto}


def chamar(metodo, url, cabecalhos, corpo=None, abrir=urllib.request.urlopen):
    dados = json.dumps(corpo).encode("utf-8") if corpo is not None else None
    req = urllib.request.Request(url, data=dados, method=metodo)
    for chave, valor in cabecalhos.items():
        req.add_header(chave, valor)
    if dados is not None:
        req.add_header("Content-Type", "application/json")
    with abrir(req, timeout=30) as resp:
        texto = resp.read().decode("utf-8")
        return resp.status, (json.loads(texto) if texto else None)


def aplicar_regra(base, regra, cabecalhos, aplicar, abrir=urllib.request.urlopen):
    """Devolve 'criada', 'atualizada' ou 'simulada:<acao>'."""
    url = "%s/api/v1/provisioning/alert-rules/%s" % (base.rstrip("/"), regra["uid"])
    try:
        chamar("GET", url, cabecalhos, abrir=abrir)
        existe = True
    except urllib.error.HTTPError as erro:
        if erro.code != 404:
            raise
        existe = False
    acao = "atualizada" if existe else "criada"
    if not aplicar:
        return "simulada:" + acao
    gravacao = dict(cabecalhos)
    gravacao["X-Disable-Provenance"] = "true"
    if existe:
        chamar("PUT", url, gravacao, regra, abrir=abrir)
    else:
        chamar("POST", "%s/api/v1/provisioning/alert-rules" % base.rstrip("/"), gravacao, regra, abrir=abrir)
    return acao


def principal(argv=None, ambiente=None, abrir=urllib.request.urlopen):
    analisador = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    analisador.add_argument("--aplicar", action="store_true", help="grava no Grafana (sem isso, só simula)")
    analisador.add_argument("--pasta", default=PASTA)
    args = analisador.parse_args(argv)
    ambiente = os.environ if ambiente is None else ambiente
    base = ambiente.get("GRAFANA_URL", "https://noc.nex.tec.br")
    cabecalhos = cabecalho_autenticacao(ambiente)
    codigo = 0
    for regra in carregar_regras(args.pasta):
        try:
            print("%-34s %s" % (regra["uid"], aplicar_regra(base, regra, cabecalhos, args.aplicar, abrir)))
        except (urllib.error.URLError, OSError) as erro:
            codigo = 1
            print("%-34s ERRO %s" % (regra["uid"], erro), file=sys.stderr)
    return codigo


if __name__ == "__main__":
    sys.exit(principal())