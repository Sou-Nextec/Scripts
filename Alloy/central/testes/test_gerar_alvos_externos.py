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
    return g.PUBLICO


def base(**extra):
    r = {"cliente": "cartorio_bruno_quintiliano", "host": "site_cartorio_bruno",
         "dominio": "cartoriobruno.not.br", "esquema": "https", "ambiente": "producao", "criticidade": "medio"}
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

    def test_sem_esquema_a_sonda_de_fora_usa_http_como_o_blackbox_do_cliente(self):
        rotulos = base()
        del rotulos["esquema"]
        alvo, _ = g.montar_alvo(rotulos, sempre_publico)
        self.assertEqual(alvo["url"], "http://cartoriobruno.not.br")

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

    def test_dominio_que_resolve_para_endereco_nao_publico_e_descartado(self):
        alvo, motivo = g.montar_alvo(base(), lambda _d: g.NAO_PUBLICO)
        self.assertIsNone(alvo)
        self.assertIn("não público", motivo)

    def test_dns_indisponivel_nao_tira_o_site_da_lista(self):
        # A sonda externa precisa continuar tentando para registrar a falha do site.
        alvo, motivo = g.montar_alvo(base(), lambda _d: g.INDISPONIVEL)
        self.assertIsNone(motivo)
        self.assertEqual(alvo["url"], "https://cartoriobruno.not.br")
        self.assertEqual(alvo["rotulos"]["origem"], "blackbox_externo")

    def test_dns_indisponivel_mantem_as_outras_validacoes(self):
        indisponivel = lambda _d: g.INDISPONIVEL  # noqa: E731
        self.assertIsNone(g.montar_alvo(base(dominio="10.0.0.5"), indisponivel)[0])
        self.assertIsNone(g.montar_alvo(base(dominio="servidor.local"), indisponivel)[0])
        self.assertIsNone(g.montar_alvo(base(esquema="ftp"), indisponivel)[0])
        self.assertIsNone(g.montar_alvo(base(caminho="//evil.com"), indisponivel)[0])
        self.assertIsNone(g.montar_alvo(base(modulo="icmp"), indisponivel)[0])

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


class SelecionarAtuais(unittest.TestCase):
    def test_so_entra_quem_esta_com_externo_sim(self):
        atuais = g.selecionar_atuais([(base(externo="sim"), 100.0), (base(host="outro"), 100.0)])
        self.assertEqual([r["host"] for r in atuais], ["site_cartorio_bruno"])

    def test_opt_out_mais_recente_tira_o_site_da_lista(self):
        # A série antiga (externo="sim") ainda está na janela de 15 min; a nova, sem o rótulo, vale.
        atuais = g.selecionar_atuais([(base(externo="sim"), 100.0), (base(), 130.0)])
        self.assertEqual(atuais, [])

    def test_opt_in_mais_recente_volta_para_a_lista(self):
        atuais = g.selecionar_atuais([(base(), 100.0), (base(externo="sim"), 130.0)])
        self.assertEqual(len(atuais), 1)

    def test_troca_de_endereco_ou_modulo_fica_so_com_a_ultima(self):
        velha = base(externo="sim", dominio="antigo.com.br", modulo="http_2xx")
        nova = base(externo="sim", dominio="novo.com.br", modulo="http_2xx_content")
        for ordem in ([(velha, 100.0), (nova, 130.0)], [(nova, 130.0), (velha, 100.0)]):
            atuais = g.selecionar_atuais(ordem)
            self.assertEqual(len(atuais), 1)
            self.assertEqual(atuais[0]["dominio"], "novo.com.br")
            lista, _ = g.montar_alvos(atuais, sempre_publico)
            self.assertEqual(lista[0]["url"], "https://novo.com.br")
            self.assertEqual(lista[0]["modulo"], "http_2xx_content")

    def test_empate_de_hora_nao_mede_por_fora(self):
        self.assertEqual(g.selecionar_atuais([(base(externo="sim"), 100.0), (base(), 100.0)]), [])

    def test_clientes_diferentes_com_o_mesmo_host_nao_se_misturam(self):
        atuais = g.selecionar_atuais([(base(cliente="c1", externo="sim"), 100.0), (base(cliente="c2", externo="sim"), 90.0)])
        self.assertEqual(sorted(r["cliente"] for r in atuais), ["c1", "c2"])

    def test_consulta_olha_todas_as_sondas_de_site_e_nao_so_o_opt_in(self):
        self.assertIn('tipo="site"', g.CONSULTA)
        self.assertIn('origem="blackbox"', g.CONSULTA)
        self.assertNotIn('externo="sim"', g.CONSULTA)


class ClassificarDns(unittest.TestCase):
    def _resolve(self, enderecos):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (e, 0)) for e in enderecos]
        return mock.patch("socket.getaddrinfo", return_value=infos)

    def test_publico(self):
        with self._resolve(["8.8.8.8", "1.1.1.1"]):
            self.assertEqual(g.classificar_dns("exemplo.com.br"), g.PUBLICO)

    def test_privado_loopback_e_link_local(self):
        for e in ("192.168.0.8", "10.1.2.3", "172.29.0.20", "127.0.0.1", "169.254.169.254", "100.64.0.1"):
            with self._resolve([e]):
                self.assertEqual(g.classificar_dns("exemplo.com.br"), g.NAO_PUBLICO, e)

    def test_misto_e_nao_publico(self):
        with self._resolve(["8.8.8.8", "192.168.0.1"]):
            self.assertEqual(g.classificar_dns("exemplo.com.br"), g.NAO_PUBLICO)

    def test_falha_de_dns_e_indisponivel_e_nao_descarte(self):
        for erro in (socket.gaierror(socket.EAI_NONAME, "NXDOMAIN"), socket.gaierror(socket.EAI_AGAIN, "timeout"),
                     socket.timeout("sem resposta"), OSError("rede fora")):
            with mock.patch("socket.getaddrinfo", side_effect=erro):
                self.assertEqual(g.classificar_dns("exemplo.com.br"), g.INDISPONIVEL, repr(erro))

    def test_resposta_vazia_e_indisponivel(self):
        with mock.patch("socket.getaddrinfo", return_value=[]):
            self.assertEqual(g.classificar_dns("exemplo.com.br"), g.INDISPONIVEL)


class ListaDuranteFalhaDeDns(unittest.TestCase):
    """Do Prometheus ao arquivo de alvos, com o DNS de verdade falhando."""

    def _gerar(self, amostras, erro_dns):
        with tempfile.TemporaryDirectory() as pasta:
            destino = os.path.join(pasta, "sites.yml")
            with mock.patch.object(g, "consultar", return_value=amostras), \
                    mock.patch("socket.getaddrinfo", side_effect=erro_dns):
                self.assertEqual(g.principal(["--saida", destino]), 0)
            with open(destino, encoding="utf-8") as f:
                return f.read()

    def test_site_elegivel_fica_no_arquivo_com_nxdomain(self):
        texto = self._gerar([(base(externo="sim"), 100.0)], socket.gaierror(socket.EAI_NONAME, "NXDOMAIN"))
        self.assertIn('- "https://cartoriobruno.not.br"', texto)
        self.assertIn('origem: "blackbox_externo"', texto)

    def test_site_elegivel_fica_no_arquivo_com_dns_fora(self):
        texto = self._gerar([(base(externo="sim"), 100.0)], socket.gaierror(socket.EAI_AGAIN, "timeout"))
        self.assertIn('- "https://cartoriobruno.not.br"', texto)

    def test_opt_out_mais_recente_continua_removendo_o_alvo(self):
        amostras = [(base(externo="sim"), 100.0), (base(), 130.0)]
        texto = self._gerar(amostras, socket.gaierror(socket.EAI_NONAME, "NXDOMAIN"))
        self.assertNotIn("cartoriobruno.not.br", texto)
        self.assertIn("controle_google", texto)

    def test_validacoes_continuam_valendo_com_dns_fora(self):
        amostras = [(base(externo="sim", dominio="10.0.0.5"), 100.0),
                    (base(externo="sim", host="outro_site", esquema="ftp"), 100.0),
                    (base(externo="sim", host="terceiro_site", dominio="srv.local"), 100.0)]
        texto = self._gerar(amostras, socket.gaierror(socket.EAI_NONAME, "NXDOMAIN"))
        self.assertNotIn("10.0.0.5", texto)
        self.assertNotIn("ftp://", texto)
        self.assertNotIn("srv.local", texto)

    def test_dns_que_responde_privado_continua_fora_da_lista(self):
        with tempfile.TemporaryDirectory() as pasta:
            destino = os.path.join(pasta, "sites.yml")
            info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 0))]
            with mock.patch.object(g, "consultar", return_value=[(base(externo="sim"), 100.0)]), \
                    mock.patch("socket.getaddrinfo", return_value=info):
                g.principal(["--saida", destino])
            with open(destino, encoding="utf-8") as f:
                self.assertNotIn("cartoriobruno.not.br", f.read())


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
            with mock.patch.object(g, "consultar", return_value=[(base(externo="sim"), 100.0)]), \
                    mock.patch.object(g, "classificar_dns", return_value=g.PUBLICO):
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
        # proxy_url e timeout são só da central (o cliente não usa proxy e mede com timeout menor): ficam fora da comparação.
        return {k: "\n".join(x for x in v if x.strip() and not x.strip().startswith(("#", "proxy_url", "timeout"))) for k, v in blocos.items()}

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

    def test_timeout_da_sonda_externa_cabe_no_scrape(self):
        central = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(central, "externos-blackbox.yml"), encoding="utf-8") as a:
            tempos = [int(x) for x in re.findall(r"^    timeout: (\d+)s\s*$", a.read(), re.M)]
        with open(os.path.join(central, "externos.alloy"), encoding="utf-8") as b:
            alloy = b.read()
        scrape = int(re.search(r'scrape_timeout\s*=\s*"(\d+)s"', alloy).group(1))
        intervalo = int(re.search(r'scrape_interval\s*=\s*"(\d+)s"', alloy).group(1))
        self.assertEqual(len(tempos), 3)
        self.assertTrue(all(t > 10 for t in tempos), tempos)
        self.assertGreater(scrape, max(tempos))
        with open(os.path.join(central, "proxy-saida-publica.py"), encoding="utf-8") as c:
            conexao = int(re.search(r"^TEMPO_CONEXAO = (\d+)", c.read(), re.M).group(1))
        self.assertLessEqual(conexao * 2, min(tempos), "a conexão do proxy não pode consumir mais da metade do timeout da sonda")
        self.assertLessEqual(scrape, intervalo)

    def test_todo_modulo_sai_pelo_proxy(self):
        central = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(central, "externos-blackbox.yml"), encoding="utf-8") as a:
            texto = "\n".join(l for l in a.read().splitlines() if not l.lstrip().startswith("#"))
        modulos = re.findall(r"^  (\w+):\s*$", texto, re.M)
        self.assertEqual(sorted(modulos), ["http_2xx", "http_2xx_content", "http_2xx_ssl"])
        self.assertEqual(texto.count('proxy_url: "http://proxy_saida_nextec:3128"'), len(modulos))
        self.assertEqual(texto.count("proxy_url:"), len(modulos))
        self.assertNotIn("proxy_from_environment", texto)
        self.assertNotIn("no_proxy", texto)

if __name__ == "__main__":
    unittest.main()