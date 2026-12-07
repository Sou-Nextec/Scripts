# -*- coding: utf-8 -*-
import asyncio
import importlib.util
import os
import unittest
import urllib.error
import urllib.request

CAMINHO = os.path.join(os.path.dirname(__file__), "..", "proxy-saida-publica.py")
spec = importlib.util.spec_from_file_location("proxy_saida_publica", CAMINHO)
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

GERADOR = os.path.join(os.path.dirname(__file__), "..", "gerar-alvos-externos.py")
spec_g = importlib.util.spec_from_file_location("gerar_alvos_externos", GERADOR)
g = importlib.util.module_from_spec(spec_g)
spec_g.loader.exec_module(g)


class EnderecoPublico(unittest.TestCase):
    def test_publicos(self):
        for e in ("8.8.8.8", "1.1.1.1", "142.250.79.36", "2606:4700:4700::1111", "2001:4860:4860::8888"):
            self.assertTrue(p.endereco_publico(e), e)

    def test_nao_publicos(self):
        ruins = ("127.0.0.1", "10.0.0.1", "10.20.0.10", "172.16.0.1", "172.29.0.20", "192.168.0.8", "169.254.169.254",
                 "100.64.0.1", "0.0.0.0", "224.0.0.251", "239.255.255.250", "255.255.255.255", "240.0.0.1",
                 "::1", "::", "fe80::1", "fc00::1", "fd00::1", "ff02::1",
                 "::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
                 "64:ff9b::a00:1", "2002:a00:1::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
                 "nao-e-ip", "", "10.0.0.1%eth0")
        for e in ruins:
            self.assertFalse(p.endereco_publico(e), e)

    def test_gerador_e_proxy_decidem_igual(self):
        # O gerador filtra antes; o proxy é quem segura. As duas regras não podem divergir.
        import socket
        from unittest import mock
        casos = ("8.8.8.8", "2606:4700:4700::1111", "127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1",
                 "224.0.0.251", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1", "fe80::1")
        for e in casos:
            familia = socket.AF_INET6 if ":" in e else socket.AF_INET
            with mock.patch("socket.getaddrinfo", return_value=[(familia, socket.SOCK_STREAM, 6, "", (e, 0))]):
                esperado = g.PUBLICO if p.endereco_publico(e) else g.NAO_PUBLICO
                self.assertEqual(g.classificar_dns("exemplo.com.br"), esperado, e)


class SepararDestino(unittest.TestCase):
    def test_validos(self):
        self.assertEqual(p.separar_destino("exemplo.com.br:443", 80), ("exemplo.com.br", 443))
        self.assertEqual(p.separar_destino("exemplo.com.br", 80), ("exemplo.com.br", 80))
        self.assertEqual(p.separar_destino("[2606:4700::1111]:443", 80), ("2606:4700::1111", 443))

    def test_invalidos(self):
        for alvo in ("", ":443", "user@exemplo.com.br", "a b.com", "exemplo.com.br:abc", "exemplo.com.br:99999",
                     "::1", "[::1", "[::1]x", "exemplo.com.br/x"):
            with self.assertRaises(p.Invalido, msg=alvo):
                p.separar_destino(alvo, 80)


def rodar(coro):
    return asyncio.run(coro)


async def origem(resposta):
    """Servidor de teste: guarda o pedido recebido e devolve a resposta."""
    pedidos = []

    async def entrada(leitor, escritor):
        dados = b""
        while b"\r\n\r\n" not in dados:
            parte = await leitor.read(4096)
            if not parte:
                break
            dados += parte
        pedidos.append(dados.decode("latin-1"))
        escritor.write(resposta)
        await escritor.drain()
        escritor.close()

    servidor = await asyncio.start_server(entrada, "127.0.0.1", 0)
    return servidor, servidor.sockets[0].getsockname()[1], pedidos


async def pedir_pelo_proxy(porta_proxy, url, seguir_redirect=True):
    def _pedir():
        # O ambiente do CI ou do agente pode ter NO_PROXY=localhost,127.0.0.1; sem limpar, o urllib ignora o proxy.
        for var in ("no_proxy", "NO_PROXY"):
            os.environ[var] = ""
        manipuladores = [urllib.request.ProxyHandler({"http": "http://127.0.0.1:%d" % porta_proxy})]
        if not seguir_redirect:
            class Sem(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *a, **k):
                    return None
            manipuladores.append(Sem())
        abridor = urllib.request.build_opener(*manipuladores)
        try:
            with abridor.open(url, timeout=10) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as erro:
            return erro.code, erro.read().decode("utf-8", "replace")
    return await asyncio.get_running_loop().run_in_executor(None, _pedir)


OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"


class ProxyHttp(unittest.TestCase):
    def test_destino_nao_publico_e_negado_com_a_politica_padrao(self):
        async def caso():
            srv, porta, pedidos = await origem(OK)
            async with srv:
                # Só libera a porta de teste; o endereço 127.0.0.1 continua sendo não público.
                proxy = await p.servir("127.0.0.1", 0, p.Politica(portas=(porta,)))
                async with proxy:
                    pp = proxy.sockets[0].getsockname()[1]
                    codigo, _ = await pedir_pelo_proxy(pp, "http://127.0.0.1:%d/" % porta)
                    self.assertEqual(codigo, 403)
                    codigo, _ = await pedir_pelo_proxy(pp, "http://localhost:%d/" % porta)
                    self.assertEqual(codigo, 403)
            self.assertEqual(pedidos, [], "nada pode chegar ao destino negado")
        rodar(caso())

    def test_porta_fora_de_80_e_443_e_negada(self):
        async def caso():
            srv, porta, pedidos = await origem(OK)
            async with srv:
                proxy = await p.servir("127.0.0.1", 0, p.Politica(publico=lambda _e: True))
                async with proxy:
                    codigo, _ = await pedir_pelo_proxy(proxy.sockets[0].getsockname()[1], "http://127.0.0.1:%d/" % porta)
                    self.assertEqual(codigo, 403)
            self.assertEqual(pedidos, [])
        rodar(caso())

    def test_destino_publico_passa_e_o_pedido_chega_limpo(self):
        async def caso():
            srv, porta, pedidos = await origem(OK)
            async with srv:
                politica = p.Politica(portas=(porta,), publico=lambda e: e == "127.0.0.1")
                proxy = await p.servir("127.0.0.1", 0, politica)
                async with proxy:
                    codigo, corpo = await pedir_pelo_proxy(proxy.sockets[0].getsockname()[1], "http://127.0.0.1:%d/a/b?x=1" % porta)
                    self.assertEqual((codigo, corpo), (200, "ok"))
            self.assertTrue(pedidos[0].startswith("GET /a/b?x=1 HTTP/1.1\r\n"), pedidos[0])
            self.assertIn("Connection: close", pedidos[0])
            self.assertNotIn("Proxy-", pedidos[0])
        rodar(caso())

    def test_redirect_para_rede_interna_e_barrado_no_segundo_salto(self):
        async def caso():
            alvo_interno = await origem(OK)
            interno_srv, interno_porta, interno_pedidos = alvo_interno
            redirect = ("HTTP/1.1 302 Found\r\nLocation: http://10.0.0.5:%d/segredo\r\nContent-Length: 0\r\n"
                        "Connection: close\r\n\r\n" % interno_porta).encode()
            pub_srv, pub_porta, _ = await origem(redirect)
            async with interno_srv, pub_srv:
                # 127.0.0.1 faz o papel do site público; qualquer outro endereço (10.0.0.5) é interno.
                politica = p.Politica(portas=(pub_porta, interno_porta), publico=lambda e: e == "127.0.0.1")
                proxy = await p.servir("127.0.0.1", 0, politica)
                async with proxy:
                    codigo, _ = await pedir_pelo_proxy(proxy.sockets[0].getsockname()[1], "http://127.0.0.1:%d/" % pub_porta)
                    self.assertEqual(codigo, 403)
            self.assertEqual(interno_pedidos, [])
        rodar(caso())

    def test_conecta_no_endereco_conferido_e_nunca_no_nome(self):
        async def caso():
            chamadas = []
            srv, porta, _ = await origem(OK)

            async def resolver(host, _porta):
                chamadas.append(("resolver", host))
                return ["127.0.0.1"]

            async def conectar(ip, porta_destino):
                chamadas.append(("conectar", ip))
                return await asyncio.open_connection(ip, porta_destino)

            async with srv:
                politica = p.Politica(portas=(porta,), publico=lambda e: e == "127.0.0.1", resolver=resolver, conectar=conectar)
                proxy = await p.servir("127.0.0.1", 0, politica)
                async with proxy:
                    codigo, _ = await pedir_pelo_proxy(proxy.sockets[0].getsockname()[1], "http://site-publico.example.net:%d/" % porta)
                    self.assertEqual(codigo, 200)
            self.assertEqual(chamadas, [("resolver", "site-publico.example.net"), ("conectar", "127.0.0.1")])
        rodar(caso())

    def test_nome_com_um_endereco_privado_no_meio_e_negado(self):
        async def caso():
            conectou = []

            async def resolver(_h, _p):
                return ["8.8.8.8", "10.0.0.1"]

            async def conectar(ip, porta):
                conectou.append(ip)
                raise OSError("não deveria conectar")

            politica = p.Politica(portas=(80,), resolver=resolver, conectar=conectar)
            with self.assertRaises(p.Proibido):
                await politica.abrir("rebind.example.net", 80)
            self.assertEqual(conectou, [])
        rodar(caso())

    def test_metodo_e_corpo_nao_permitidos(self):
        async def caso():
            proxy = await p.servir("127.0.0.1", 0, p.Politica(publico=lambda _e: True))
            async with proxy:
                porta = proxy.sockets[0].getsockname()[1]
                for bruto, esperado in (
                        (b"POST http://exemplo.com.br/ HTTP/1.1\r\nHost: x\r\n\r\n", b" 405 "),
                        (b"GET http://exemplo.com.br/ HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcde", b" 400 "),
                        (b"GET /relativo HTTP/1.1\r\n\r\n", b" 400 "),
                        (b"GET ftp://exemplo.com.br/ HTTP/1.1\r\n\r\n", b" 400 "),
                        (b"lixo\r\n\r\n", b" 400 "),
                        (b"CONNECT 127.0.0.1:22 HTTP/1.1\r\n\r\n", b" 403 ")):
                    leitor, escritor = await asyncio.open_connection("127.0.0.1", porta)
                    escritor.write(bruto)
                    await escritor.drain()
                    resposta = await asyncio.wait_for(leitor.read(200), 10)
                    escritor.close()
                    self.assertIn(esperado, resposta.split(b"\r\n")[0] + b" ", bruto)
        rodar(caso())


class PrazoDeConexao(unittest.TestCase):
    """Tentativas escalonadas: o endereço seguinte entra sem cancelar o anterior; vale o primeiro que conectar."""

    def rodar_com(self, prazo, atraso, enderecos, conectar):
        antes = (p.TEMPO_CONEXAO, p.ATRASO_TENTATIVA)
        p.TEMPO_CONEXAO, p.ATRASO_TENTATIVA = prazo, atraso
        try:
            async def caso():
                async def resolver(_h, _p):
                    return enderecos

                inicio = asyncio.get_running_loop().time()
                politica = p.Politica(portas=(80,), resolver=resolver, conectar=conectar)
                try:
                    resultado = await politica.abrir("site.example.com", 80)
                except p.Falha as erro:
                    resultado = erro
                return resultado, asyncio.get_running_loop().time() - inicio
            return rodar(caso())
        finally:
            p.TEMPO_CONEXAO, p.ATRASO_TENTATIVA = antes

    def test_endereco_lento_que_conecta_vale_mesmo_com_o_seguinte_indisponivel(self):
        # Regressão: dividir o prazo cortava o primeiro endereço (conecta em 0,6 s) quando o segundo falha.
        async def conectar(ip, porta):
            if ip == "8.8.8.8":
                await asyncio.sleep(0.6)
                return "ok"
            raise OSError("indisponível")

        resultado, tempo = self.rodar_com(1.0, 0.1, ["8.8.8.8", "8.8.4.4"], conectar)
        self.assertEqual(resultado, "ok")
        self.assertLess(tempo, 1.0)

    def test_endereco_lento_que_conecta_vale_mesmo_com_o_seguinte_travado(self):
        async def conectar(ip, porta):
            await asyncio.sleep(0.6 if ip == "8.8.8.8" else 30)
            return "ok"

        resultado, tempo = self.rodar_com(1.0, 0.1, ["8.8.8.8", "8.8.4.4"], conectar)
        self.assertEqual(resultado, "ok")
        self.assertLess(tempo, 1.0)

    def test_primeiro_travado_deixa_o_segundo_conectar_logo(self):
        async def conectar(ip, porta):
            if ip == "8.8.8.8":
                await asyncio.sleep(30)
            return ip

        resultado, tempo = self.rodar_com(1.0, 0.1, ["8.8.8.8", "8.8.4.4"], conectar)
        self.assertEqual(resultado, "8.8.4.4")
        self.assertLess(tempo, 0.5)

    def test_falha_rapida_passa_ao_seguinte_sem_esperar_o_atraso(self):
        async def conectar(ip, porta):
            if ip == "8.8.8.8":
                raise ConnectionRefusedError("recusou")
            return ip

        resultado, tempo = self.rodar_com(2.0, 1.5, ["8.8.8.8", "8.8.4.4"], conectar)
        self.assertEqual(resultado, "8.8.4.4")
        self.assertLess(tempo, 0.5)

    def test_todos_travados_nao_passam_do_prazo(self):
        async def conectar(ip, porta):
            await asyncio.sleep(30)

        resultado, tempo = self.rodar_com(0.6, 0.1, ["8.8.8.8", "8.8.4.4", "1.1.1.1"], conectar)
        self.assertIsInstance(resultado, p.Falha)
        self.assertLess(tempo, 1.0)

    def test_todos_recusados_falham_na_hora(self):
        async def conectar(ip, porta):
            raise ConnectionRefusedError("recusou")

        resultado, tempo = self.rodar_com(2.0, 1.5, ["8.8.8.8", "8.8.4.4"], conectar)
        self.assertIsInstance(resultado, p.Falha)
        self.assertLess(tempo, 0.5)

    def test_tentativa_perdedora_e_cancelada(self):
        cancelada = []

        async def conectar(ip, porta):
            if ip == "8.8.8.8":
                return "ok"
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                cancelada.append(ip)
                raise

        async def resolver(_h, _p):
            return ["8.8.4.4", "8.8.8.8"]

        antes = p.ATRASO_TENTATIVA
        p.ATRASO_TENTATIVA = 0.05
        try:
            async def caso():
                politica = p.Politica(portas=(80,), resolver=resolver, conectar=conectar)
                self.assertEqual(await politica.abrir("site.example.com", 80), "ok")
            rodar(caso())
        finally:
            p.ATRASO_TENTATIVA = antes
        self.assertEqual(cancelada, ["8.8.4.4"])

    def test_conexao_que_termina_junto_com_a_vencedora_e_fechada(self):
        fechadas = []

        class Escritor:
            def __init__(self, ip):
                self.ip = ip

            def close(self):
                fechadas.append(self.ip)

        iniciadas = []
        portao = []

        async def conectar(ip, porta):
            if not portao:
                portao.append(asyncio.Event())
            iniciadas.append(ip)
            if len(iniciadas) == 2:
                portao[0].set()  # as duas terminam no mesmo instante
            await portao[0].wait()
            return ("leitor", Escritor(ip))

        resultado, _ = self.rodar_com(1.0, 0.01, ["8.8.8.8", "8.8.4.4"], conectar)
        usada = resultado[1].ip
        self.assertEqual(fechadas, [ip for ip in ("8.8.8.8", "8.8.4.4") if ip != usada])


class LogDosBloqueios(unittest.TestCase):
    def test_bloqueio_aparece_no_stderr_sem_precisar_de_flush(self):
        import contextlib
        import io

        async def caso():
            proxy = await p.servir("127.0.0.1", 0, p.Politica())
            async with proxy:
                porta = proxy.sockets[0].getsockname()[1]
                leitor, escritor = await asyncio.open_connection("127.0.0.1", porta)
                escritor.write(b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                await escritor.drain()
                self.assertIn(b" 403 ", (await asyncio.wait_for(leitor.read(200), 10)).split(b"\r\n")[0] + b" ")
                escritor.close()
        erro = io.StringIO()
        with contextlib.redirect_stderr(erro):
            rodar(caso())
        self.assertIn("negado: 127.0.0.1 resolve para endereço não público", erro.getvalue())


class ProxyConnect(unittest.TestCase):
    def test_tunel_https_passa_bytes_para_destino_publico(self):
        async def caso():
            async def eco(leitor, escritor):
                dados = await leitor.read(100)
                escritor.write(b"eco:" + dados)
                await escritor.drain()
                escritor.close()
            srv = await asyncio.start_server(eco, "127.0.0.1", 0)
            porta = srv.sockets[0].getsockname()[1]
            async with srv:
                proxy = await p.servir("127.0.0.1", 0, p.Politica(portas=(porta,), publico=lambda e: e == "127.0.0.1"))
                async with proxy:
                    leitor, escritor = await asyncio.open_connection("127.0.0.1", proxy.sockets[0].getsockname()[1])
                    escritor.write(("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: x\r\n\r\n" % porta).encode())
                    await escritor.drain()
                    primeira = await asyncio.wait_for(leitor.readline(), 10)
                    self.assertIn(b"200", primeira)
                    await leitor.readline()
                    escritor.write(b"ola")
                    await escritor.drain()
                    self.assertEqual(await asyncio.wait_for(leitor.read(100), 10), b"eco:ola")
                    escritor.close()
        rodar(caso())

    def test_connect_para_rede_interna_e_negado(self):
        async def caso():
            proxy = await p.servir("127.0.0.1", 0)
            async with proxy:
                for destino in ("127.0.0.1:443", "10.20.0.10:443", "169.254.169.254:80", "[::1]:443", "172.29.0.20:9090"):
                    leitor, escritor = await asyncio.open_connection("127.0.0.1", proxy.sockets[0].getsockname()[1])
                    escritor.write(("CONNECT %s HTTP/1.1\r\n\r\n" % destino).encode())
                    await escritor.drain()
                    primeira = await asyncio.wait_for(leitor.readline(), 10)
                    escritor.close()
                    self.assertIn(b" 403 ", primeira, destino)
        rodar(caso())


class FragmentoDoCompose(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "proxy-saida-publica.compose.yml"), encoding="utf-8") as a:
            self.texto = a.read()

    def test_regras_da_stack(self):
        linhas = [l.split("#")[0] for l in self.texto.splitlines()]
        codigo = "\n".join(linhas)
        self.assertNotIn("ports:", codigo, "nenhum contêiner publica porta")
        self.assertRegex(codigo, r"image: python:\d+\.\d+\.\d+-slim")
        self.assertIn('user: "65534:65534"', codigo)
        self.assertIn("read_only: true", codigo)
        self.assertIn("no-new-privileges:true", codigo)
        self.assertIn("monitoramento_interno", codigo)

    def test_nome_e_porta_batem_com_o_blackbox(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "externos-blackbox.yml"), encoding="utf-8") as a:
            blackbox = a.read()
        self.assertIn("proxy_saida_nextec:", self.texto)
        self.assertIn("0.0.0.0:3128", self.texto)
        self.assertIn("http://proxy_saida_nextec:3128", blackbox)


if __name__ == "__main__":
    unittest.main()
