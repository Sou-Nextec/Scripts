# -*- coding: utf-8 -*-
import importlib.util
import os
import re
import socket
import tempfile
import unittest
from unittest import mock

CAMINHO = os.path.join(os.path.dirname(__file__), "..", "gerar-alvos-externos.py")
spec = importlib.util.spec_from_file_location("gerar_alvos_externos", CAMINHO)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


def sempre_publico(_dominio):
    return True


def base(**extra):
    r = {"cliente": "cartorio_bruno_quintiliano", "host": "site_cartorio_bruno",
         "dominio": "cartoriobruno.not.br", "ambiente": "producao", "criticidade": "medio"}
    r.update(extra)
    return r


class MontarAlvo(unittest.TestCase):
    def test_alvo_valido_herda_rotulos_e_vira_externo(self):
        alvo, motivo = g.montar_alvo(base(), sempre_publico)
        self.assertIsNone(motivo)
        self.assertEqual(alvo["url"], "https://cartoriobruno.not.br")
        self.assertEqual(alvo["modulo"], "http_2xx")
        self.assertEqual(alvo["rotulos"]["origem"], "blackbox_externo")
        self.assertEqual(alvo["rotulos"]["local"], "internet")
        self.assertEqual(alvo["rotulos"]["tipo"], "site")
        self.assertEqual(alvo["rotulos"]["host"], "site_cartorio_bruno")

    def test_esquema_http_e_caminho(self):
        alvo, _ = g.montar_alvo(base(esquema="http", caminho="/login"), sempre_publico)
        self.assertEqual(alvo["url"], "http://cartoriobruno.not.br/login")

    def test_modulo_do_teste_interno_vai_para_a_sonda_externa(self):
        for modulo in ("http_2xx", "http_2xx_ssl", "http_2xx_content"):
            alvo, motivo = g.montar_alvo(base(modulo=modulo), sempre_publico)
            self.assertIsNone(motivo)
            self.assertEqual(alvo["modulo"], modulo)

    def test_modulo_que_nao_e_http_nao_vai_para_fora(self):
        for modulo in ("icmp_ipv4", "tcp_connect", "dns_udp", "qualquer"):
            alvo, motivo = g.montar_alvo(base(modulo=modulo), sempre_publico)
            self.assertIsNone(alvo, modulo)
            self.assertIn("módulo", motivo)

    def test_query_da_url_e_mantida(self):
        alvo, _ = g.montar_alvo(base(caminho="/busca?q=a&p=2"), sempre_publico)
        self.assertEqual(alvo["url"], "https://cartoriobruno.not.br/busca?q=a&p=2")
        alvo, _ = g.montar_alvo(base(caminho="/?tenant=7"), sempre_publico)
        self.assertEqual(alvo["url"], "https://cartoriobruno.not.br/?tenant=7")

    def test_query_perigosa_e_recusada(self):
        for caminho in ("/a?x=\"1", "/a?x=1 2", "/a?x=1#frag", "?x=1", "/a?x=<s>"):
            self.assertIsNone(g.montar_alvo(base(caminho=caminho), sempre_publico)[0], caminho)

    def test_rejeita_ip_literal(self):
        for dominio in ("192.168.0.8", "8.8.8.8", "[::1]"):
            alvo, motivo = g.montar_alvo(base(dominio=dominio), sempre_publico)
            self.assertIsNone(alvo, dominio)
            self.assertIn("domínio", motivo)

    def test_rejeita_dominio_interno(self):
        for dominio in ("monitor.cbq.local", "nas.lan", "app.corp", "x.intranet"):
            alvo, motivo = g.montar_alvo(base(dominio=dominio), sempre_publico)
            self.assertIsNone(alvo, dominio)

    def test_rejeita_esquema_e_caminho_perigosos(self):
        self.assertIsNone(g.montar_alvo(base(esquema="ftp"), sempre_publico)[0])
        self.assertIsNone(g.montar_alvo(base(esquema="file"), sempre_publico)[0])
        self.assertIsNone(g.montar_alvo(base(caminho="/a b"), sempre_publico)[0])
        self.assertIsNone(g.montar_alvo(base(caminho="//evil.com"), sempre_publico)[0])
        self.assertIsNone(g.montar_alvo(base(caminho="login"), sempre_publico)[0])

    def test_rejeita_cliente_e_host_invalidos(self):
        self.assertIsNone(g.montar_alvo(base(cliente="Cliente X"), sempre_publico)[0])
        self.assertIsNone(g.montar_alvo(base(host='a"b'), sempre_publico)[0])
        self.assertIsNone(g.montar_alvo(base(host=""), sempre_publico)[0])

    def test_dominio_que_nao_resolve_publico_e_descartado(self):
        alvo, motivo = g.montar_alvo(base(), lambda _d: False)
        self.assertIsNone(alvo)
        self.assertIn("público", motivo)

    def test_ambiente_e_criticidade_invalidos_caem_no_padrao(self):
        alvo, _ = g.montar_alvo(base(ambiente="x", criticidade="y"), sempre_publico)
        self.assertEqual(alvo["rotulos"]["ambiente"], "producao")
        self.assertEqual(alvo["rotulos"]["criticidade"], "medio")


class MontarAlvos(unittest.TestCase):
    def test_ordena_e_remove_duplicados(self):
        series = [base(host="b_site"), base(host="a_site"), base(host="a_site")]
        lista, descartes = g.montar_alvos(series, sempre_publico)
        self.assertEqual([a["rotulos"]["host"] for a in lista], ["a_site", "b_site"])
        self.assertEqual(descartes, [])

    def test_nome_unico_e_colisao_entre_clientes(self):
        series = [base(cliente="c1", host="site"), base(cliente="c2", host="site"),
                  base(cliente="c1", host="outro")]
        lista, _ = g.montar_alvos(series, sempre_publico)
        nomes = {(a["rotulos"]["cliente"], a["rotulos"]["host"]): a["nome"] for a in lista}
        self.assertEqual(nomes[("c1", "outro")], "externo_outro")
        self.assertEqual(nomes[("c1", "site")], "externo_c1_site")
        self.assertEqual(nomes[("c2", "site")], "externo_c2_site")

    def test_descartes_sao_listados(self):
        lista, descartes = g.montar_alvos([base(dominio="10.0.0.1")], sempre_publico)
        self.assertEqual(lista, [])
        self.assertEqual(descartes[0][:2], ("cartorio_bruno_quintiliano", "site_cartorio_bruno"))


class ResolverPublico(unittest.TestCase):
    def _resolve(self, enderecos):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (e, 0)) for e in enderecos]
        return mock.patch("socket.getaddrinfo", return_value=infos)

    def test_publico(self):
        with self._resolve(["8.8.8.8", "1.1.1.1"]):
            self.assertTrue(g.resolver_publico("exemplo.com.br"))

    def test_privado_loopback_e_link_local(self):
        for e in ("192.168.0.8", "10.1.2.3", "172.29.0.20", "127.0.0.1", "169.254.169.254", "100.64.0.1"):
            with self._resolve([e]):
                self.assertFalse(g.resolver_publico("exemplo.com.br"), e)

    def test_misto_e_recusado(self):
        with self._resolve(["8.8.8.8", "192.168.0.1"]):
            self.assertFalse(g.resolver_publico("exemplo.com.br"))

    def test_falha_de_dns(self):
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror):
            self.assertFalse(g.resolver_publico("exemplo.com.br"))


class Saida(unittest.TestCase):
    def test_yaml_tem_alvo_e_controles_sem_cliente(self):
        alvo, _ = g.montar_alvo(base(), sempre_publico)
        alvo["nome"] = "externo_site_cartorio_bruno"
        texto = g.emitir_yaml([alvo] + g.alvos_de_controle())
        self.assertIn('- "https://cartoriobruno.not.br"', texto)
        self.assertIn('name: "externo_site_cartorio_bruno"', texto)
        self.assertIn('origem: "blackbox_externo"', texto)
        self.assertIn('origem: "controle_externo"', texto)
        blocos_controle = texto.split('name: "controle_google"')[1].split("- targets:")[0]
        self.assertNotIn("cliente:", blocos_controle)
        self.assertTrue(texto.endswith("\n"))

    def test_yaml_escapa_aspas(self):
        alvo = {"nome": 'x"y', "url": "https://a.com.br", "modulo": "m", "rotulos": {"host": 'a"b'}}
        self.assertIn('name: "x\\"y"', g.emitir_yaml([alvo]))

    def test_gravar_se_mudou_e_atomico(self):
        with tempfile.TemporaryDirectory() as pasta:
            destino = os.path.join(pasta, "externos", "sites.yml")
            self.assertTrue(g.gravar_se_mudou(destino, "a\n"))
            self.assertFalse(g.gravar_se_mudou(destino, "a\n"))
            self.assertTrue(g.gravar_se_mudou(destino, "b\n"))
            with open(destino, encoding="utf-8") as f:
                self.assertEqual(f.read(), "b\n")
            self.assertEqual(os.listdir(os.path.dirname(destino)), ["sites.yml"])

    def test_prometheus_fora_nao_mexe_no_arquivo(self):
        with tempfile.TemporaryDirectory() as pasta:
            destino = os.path.join(pasta, "sites.yml")
            with open(destino, "w", encoding="utf-8") as f:
                f.write("antigo\n")
            with mock.patch.object(g, "consultar", side_effect=OSError("fora")):
                codigo = g.principal(["--saida", destino])
            self.assertEqual(codigo, 2)
            with open(destino, encoding="utf-8") as f:
                self.assertEqual(f.read(), "antigo\n")

    def test_fluxo_completo_com_consulta_simulada(self):
        with tempfile.TemporaryDirectory() as pasta:
            destino = os.path.join(pasta, "sites.yml")
            with mock.patch.object(g, "consultar", return_value=[base()]), \
                    mock.patch.object(g, "resolver_publico", return_value=True):
                self.assertEqual(g.principal(["--saida", destino]), 0)
            with open(destino, encoding="utf-8") as f:
                texto = f.read()
            self.assertIn("externo_site_cartorio_bruno", texto)
            self.assertIn("controle_google", texto)


class EspelhoDosModulosTest(unittest.TestCase):
    """O blackbox da central tem que medir igual ao do cliente (mesmo timeout e mesmas regras)."""

    @staticmethod
    def _modulos(texto):
        blocos, atual = {}, None
        for linha in texto.splitlines():
            m = re.match(r"^  (http_2xx\w*):\s*$", linha)
            if m:
                atual = m.group(1)
                blocos[atual] = []
            elif atual and (linha.startswith("   ") or not linha.strip()):
                blocos[atual].append(linha.rstrip())
            elif re.match(r"^\S", linha) or re.match(r"^  \S", linha):
                atual = None
        return {k: "\n".join(x for x in v if x.strip() and not x.strip().startswith("#")) for k, v in blocos.items()}

    def test_blackbox_externo_espelha_o_cliente(self):
        central = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(central, "externos-blackbox.yml"), encoding="utf-8") as a:
            externo = self._modulos(a.read())
        with open(os.path.join(os.path.dirname(central), "install-nextec-monitoring-linux-v2.sh"), encoding="utf-8") as b:
            cliente = self._modulos(b.read())
        for nome in ("http_2xx", "http_2xx_ssl", "http_2xx_content"):
            self.assertIn(nome, externo)
            self.assertIn(nome, cliente)
            self.assertEqual(externo[nome], cliente[nome], nome)

if __name__ == "__main__":
    unittest.main()