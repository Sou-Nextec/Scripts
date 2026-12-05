# -*- coding: utf-8 -*-
"""Confere a função site_externo_partes do instalador Linux contra as regras da central."""
import importlib.util
import os
import re
import shutil
import subprocess
import tempfile
import unittest

RAIZ = os.path.join(os.path.dirname(__file__), "..", "..")
INSTALADOR = os.path.join(RAIZ, "install-nextec-monitoring-linux-v2.sh")
GERADOR = os.path.join(RAIZ, "central", "gerar-alvos-externos.py")
BASH = next((p for p in (r"C:\Program Files\Git\bin\bash.exe", shutil.which("bash") or "") if p and os.path.exists(p)), None)

spec = importlib.util.spec_from_file_location("gerar_alvos_externos", GERADOR)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


def funcao_do_instalador():
    with open(INSTALADOR, encoding="utf-8") as arq:
        texto = arq.read()
    achou = re.search(r"^site_externo_partes\(\) \{\n.*?^\}\n", texto, re.S | re.M)
    assert achou, "função site_externo_partes não encontrada no instalador"
    return achou.group(0)


def no_bash(addr, modulo="http_2xx_content"):
    script = funcao_do_instalador() + '\nif site_externo_partes "$1" "$2"; then echo "ok|$SITE_ESQUEMA|$SITE_DOMINIO|$SITE_CAMINHO"; else echo "no"; fi\n'
    saida = subprocess.run([BASH, "-c", script, "x", addr, modulo], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert saida.returncode == 0, saida.stderr
    return saida.stdout.strip().splitlines()[-1]


@unittest.skipUnless(BASH, "bash não encontrado")
class SiteExternoPartes(unittest.TestCase):
    def test_aceita_e_separa(self):
        casos = {
            "https://cartoriobruno.not.br": "ok|https|cartoriobruno.not.br|",
            "https://CartorioBruno.not.br/": "ok|https|cartoriobruno.not.br|",
            "http://exemplo.com.br/login?x=1": "ok|http|exemplo.com.br|/login?x=1",
            "https://exemplo.com.br/busca?q=a&p=2": "ok|https|exemplo.com.br|/busca?q=a&p=2",
            "https://exemplo.com.br?tenant=7": "ok|https|exemplo.com.br|/?tenant=7",
            "https://exemplo.com.br/app/#/entrada": "ok|https|exemplo.com.br|/app/",
            "exemplo.com.br": "ok|http|exemplo.com.br|",
            "https://a.exemplo.com.br/app/v1": "ok|https|a.exemplo.com.br|/app/v1",
        }
        for addr, esperado in casos.items():
            self.assertEqual(no_bash(addr), esperado, addr)

    def test_recusa_o_que_nao_e_publico(self):
        for addr in ("192.168.0.5", "https://10.0.0.1", "https://monitor.cbq.local", "https://nas.lan:5001",
                     "https://exemplo.com.br:8443", "https://user@exemplo.com.br", "ftp://exemplo.com.br",
                     "localhost", "https://exemplo.com.br//evil.com", "https://exemplo", "https://[::1]"):
            self.assertEqual(no_bash(addr), "no", addr)

    def test_recusa_modulo_que_nao_e_http(self):
        for modulo in ("icmp_ipv4", "tcp_connect", "dns_udp"):
            self.assertEqual(no_bash("https://exemplo.com.br", modulo), "no", modulo)

    def test_o_que_o_instalador_emite_a_central_aceita_e_monta_a_mesma_url(self):
        publico = lambda _d: True
        for addr, url in (("https://cartoriobruno.not.br", "https://cartoriobruno.not.br"),
                          ("exemplo.com.br/login", "http://exemplo.com.br/login"),
                          ("http://exemplo.com.br/busca?q=a&p=2", "http://exemplo.com.br/busca?q=a&p=2"),
                          ("https://exemplo.com.br?tenant=7", "https://exemplo.com.br/?tenant=7")):
            ok, esquema, dominio, caminho = no_bash(addr).split("|")
            self.assertEqual(ok, "ok", addr)
            rotulos = {"cliente": "c1", "host": "site", "dominio": dominio, "esquema": esquema, "modulo": "http_2xx_content"}
            if caminho:
                rotulos["caminho"] = caminho
            alvo, motivo = g.montar_alvo(rotulos, publico)
            self.assertIsNotNone(alvo, "%s: %s" % (addr, motivo))
            self.assertEqual(alvo["url"], url, addr)

    def test_host_sem_esquema_fica_em_http_como_o_blackbox(self):
        # O Blackbox do cliente completa "exemplo.com.br" com http://; a sonda de fora tem que medir o mesmo endereço.
        self.assertEqual(no_bash("exemplo.com.br"), "ok|http|exemplo.com.br|")
        self.assertEqual(no_bash("exemplo.com.br/entrar?x=1"), "ok|http|exemplo.com.br|/entrar?x=1")
        alvo, _ = g.montar_alvo({"cliente": "c1", "host": "site", "dominio": "exemplo.com.br"}, lambda _d: True)
        self.assertEqual(alvo["url"], "http://exemplo.com.br")

    def test_instalador_emite_o_modulo_do_teste(self):
        with open(INSTALADOR, encoding="utf-8") as arq:
            texto = arq.read()
        self.assertIn('modulo=\\"$(alloy_escape "$bb_module")\\"', texto)


INSTALADOR_WIN = os.path.join(RAIZ, "install-nextec-monitoring-windows-v2.ps1")
POWERSHELL = shutil.which("powershell")


def no_powershell(addr, modulo="http_2xx_content"):
    with open(INSTALADOR_WIN, encoding="utf-8-sig") as arq:
        texto = arq.read()
    achou = re.search(r"^function Get-SiteExternoPartes \{\n.*?^\}\n", texto.replace("\r\n", "\n"), re.S | re.M)
    assert achou, "função Get-SiteExternoPartes não encontrada no instalador Windows"
    script = achou.group(0) + (
        "\n$r = Get-SiteExternoPartes -Address $args[0] -Module $args[1]\n"
        "if ($null -ne $r) { \"ok|$($r.Esquema)|$($r.Dominio)|$($r.Caminho)\" } else { 'no' }\n")
    with tempfile.TemporaryDirectory() as pasta:
        arquivo = os.path.join(pasta, "t.ps1")
        with open(arquivo, "w", encoding="utf-8-sig") as arq:
            arq.write(script)
        saida = subprocess.run([POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", arquivo, addr, modulo],
                               capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert saida.returncode == 0, saida.stderr
    return saida.stdout.strip().splitlines()[-1]


@unittest.skipUnless(BASH and POWERSHELL, "bash ou powershell não encontrado")
class MesmaDecisaoNosDoisInstaladores(unittest.TestCase):
    ENDERECOS = ("https://exemplo.com.br/busca?q=a&p=2", "https://exemplo.com.br?tenant=7", "https://exemplo.com.br/app/#/entrada",
                 "https://cartoriobruno.not.br", "https://CartorioBruno.not.br/", "http://exemplo.com.br/login?x=1",
                 "exemplo.com.br", "https://a.exemplo.com.br/app/v1", "192.168.0.5", "https://10.0.0.1",
                 "https://monitor.cbq.local", "https://nas.lan:5001", "https://exemplo.com.br:8443",
                 "https://user@exemplo.com.br", "ftp://exemplo.com.br", "localhost", "https://exemplo.com.br//evil.com",
                 "https://exemplo", "https://[::1]")

    def test_linux_e_windows_decidem_igual(self):
        for addr in self.ENDERECOS:
            self.assertEqual(no_powershell(addr), no_bash(addr), addr)

    def test_modulo_que_nao_e_http(self):
        for modulo in ("icmp_ipv4", "tcp_connect", "dns_udp"):
            self.assertEqual(no_powershell("https://exemplo.com.br", modulo), "no", modulo)

if __name__ == "__main__":
    unittest.main()