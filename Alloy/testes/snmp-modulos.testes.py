#!/usr/bin/env python3
"""Testes dos snmp.yml homologados (Alloy/snmp).

1. Métrica com o mesmo nome duas vezes no mesmo módulo derruba a coleta
   inteira do equipamento ("was collected before with the same name and
   label values"): nenhum módulo pode repetir nome de métrica.
2. begemotIfMaxspeed fica fora do pfSense: o pfSense devolve vários valores
   para esse OID sem índice, e a coleta do firewall inteira falhava
   (DTV, 29/11/2026).

Uso: python3 Alloy/testes/snmp-modulos.testes.py
"""

import re
import sys
from collections import Counter
from pathlib import Path

PASTA = Path(__file__).resolve().parent.parent / "snmp"
MODULO = re.compile(r"^  ([A-Za-z0-9_]+):\s*$")
METRICA = re.compile(r"^    - name: (\S+)\s*$")


def modulos(texto: str) -> dict:
    """Nome do módulo -> nomes das métricas, lendo o YAML pela indentação."""
    resultado, atual, em_modules = {}, None, False
    for linha in texto.splitlines():
        if linha.startswith("modules:"):
            em_modules = True
            continue
        if em_modules and linha and not linha.startswith(" ") and not linha.startswith("#"):
            em_modules = False
        if not em_modules:
            continue
        m = MODULO.match(linha)
        if m:
            atual = m.group(1)
            resultado.setdefault(atual, [])
            continue
        m = METRICA.match(linha)
        if m and atual:
            resultado[atual].append(m.group(1))
    return resultado


def main() -> int:
    falhas = []
    arquivos = sorted(PASTA.glob("*.yml"))
    if not arquivos:
        falhas.append("nenhum snmp.yml encontrado em Alloy/snmp")
    for arquivo in arquivos:
        mods = modulos(arquivo.read_text(encoding="utf-8"))
        if not mods:
            falhas.append(f"{arquivo.name}: nenhum módulo lido")
        for nome, metricas in mods.items():
            repetidas = sorted(n for n, c in Counter(metricas).items() if c > 1)
            if repetidas:
                falhas.append(f"{arquivo.name} {nome}: métricas repetidas {repetidas}")
            if arquivo.name == "pfsense.yml" and "begemotIfMaxspeed" in metricas:
                falhas.append(f"{arquivo.name} {nome}: begemotIfMaxspeed derruba a coleta do pfSense")
    for f in falhas:
        print("FALHA:", f)
    print(f"{len(arquivos)} arquivos verificados, {len(falhas)} falha(s)")
    return 1 if falhas else 0


if __name__ == "__main__":
    sys.exit(main())
