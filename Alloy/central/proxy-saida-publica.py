#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Proxy de saída só para a internet pública (sonda externa da central Nextec).

O blackbox da central mede sites que os clientes informam. O gerador de alvos confere o DNS
na hora de montar a lista, mas o exporter resolve o nome de novo a cada teste e segue
redirecionamentos, então só essa conferência não segura o destino (DNS que muda, redirect
para 169.254.169.254, 10.x, 172.29.0.x). Este proxy fecha isso na conexão:

  * o blackbox usa este proxy em todos os módulos (proxy_url em externos-blackbox.yml);
    como o redirect passa pelo mesmo cliente HTTP, cada salto também passa por aqui;
  * o nome é resolvido aqui, uma vez por conexão, e a conexão é feita no endereço já
    conferido (nunca no nome), então não há segunda resolução para trocar;
  * só segue se TODOS os endereços do nome forem públicos e a porta for 80 ou 443;
  * só GET e HEAD sem corpo (HTTP) e CONNECT (HTTPS).

Só biblioteca padrão. Escuta em --escutar (padrão 0.0.0.0:3128, dentro do contêiner, sem
porta publicada no host).
"""
import argparse
import asyncio
import ipaddress
import socket
import sys

PORTAS_PERMITIDAS = (80, 443)
ESCUTAR_PADRAO = "0.0.0.0:3128"
LIMITE_CABECALHO = 32 * 1024
MAX_CABECALHOS = 100
TEMPO_CABECALHO = 10
TEMPO_CONEXAO = 10  # prazo único para conectar, valendo para o conjunto de endereços do nome
ATRASO_TENTATIVA = 0.25  # espera antes de abrir a tentativa no endereço seguinte (a anterior continua ativa)
TEMPO_OCIOSO = 30
TEMPO_MAXIMO = 60
MAX_CONEXOES = 64
SOMENTE_MULTISSALTO = ("proxy-connection", "proxy-authorization", "connection", "keep-alive", "te",
                       "trailer", "upgrade", "host", "transfer-encoding", "content-length")

# Faixas que is_global do Python não cobre bem em todas as versões: NAT64 e 6to4 embutem IPv4
# (podem apontar para rede interna por gateway), Teredo idem.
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


class Politica:
    """O que o proxy deixa passar. Os testes trocam as peças; em produção valem os padrões."""

    def __init__(self, portas=PORTAS_PERMITIDAS, publico=endereco_publico, resolver=None, conectar=None):
        self.portas = tuple(portas)
        self.publico = publico
        self.resolver = resolver or self._resolver
        self.conectar = conectar or self._conectar

    @staticmethod
    async def _resolver(host, porta):
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, porta, type=socket.SOCK_STREAM)
        vistos = []
        for info in infos:
            ip = info[4][0]
            if ip not in vistos:
                vistos.append(ip)
        return sorted(vistos, key=lambda e: ":" in e)  # IPv4 primeiro

    @staticmethod
    async def _conectar(ip, porta):
        return await asyncio.wait_for(asyncio.open_connection(ip, porta), TEMPO_CONEXAO)

    async def abrir(self, host, porta):
        """Devolve (leitor, escritor) ligado a um endereço público ou levanta Proibido/Falha."""
        if porta not in self.portas:
            raise Proibido("porta %s não permitida" % porta)
        try:
            enderecos = await self.resolver(host, porta)
        except OSError:
            raise Falha("nome não resolve")
        if not enderecos:
            raise Falha("nome não resolve")
        for e in enderecos:
            if not self.publico(e):
                raise Proibido("%s resolve para endereço não público" % host)
        return await self._primeiro_que_conecta(enderecos, porta)  # sempre no endereço conferido, nunca no nome

    async def _primeiro_que_conecta(self, enderecos, porta):
        """Tentativas escalonadas: o endereço seguinte entra após ATRASO_TENTATIVA ou assim que o anterior falha,
        sem cancelar o anterior. Vale a primeira conexão pronta, dentro do prazo TEMPO_CONEXAO do conjunto."""
        loop = asyncio.get_running_loop()
        limite = loop.time() + TEMPO_CONEXAO
        pendentes = set()
        proximo = 0
        ultimo = "tempo esgotado"
        try:
            while True:
                if proximo < len(enderecos):
                    pendentes.add(asyncio.ensure_future(self.conectar(enderecos[proximo], porta)))
                    proximo += 1
                restante = limite - loop.time()
                if not pendentes or restante <= 0:
                    break
                espera = min(restante, ATRASO_TENTATIVA) if proximo < len(enderecos) else restante
                prontos, pendentes = await asyncio.wait(pendentes, timeout=espera, return_when=asyncio.FIRST_COMPLETED)
                vencedor = None
                for tarefa in prontos:
                    try:
                        conexao = tarefa.result()
                    except (OSError, asyncio.TimeoutError) as erro:
                        ultimo = erro
                        continue
                    if vencedor is None:
                        vencedor = conexao
                    else:
                        fechar(conexao)
                if vencedor is not None:
                    return vencedor
        finally:
            for tarefa in pendentes:
                tarefa.cancel()
            for resultado in await asyncio.gather(*pendentes, return_exceptions=True):
                if not isinstance(resultado, BaseException):
                    fechar(resultado)  # terminou no instante do cancelamento: não deixa a conexão aberta
        raise Falha("sem conexão (%s)" % ultimo)


def fechar(conexao):
    """Fecha o escritor de uma conexão (leitor, escritor) que não vai ser usada."""
    try:
        conexao[1].close()
    except Exception:
        pass


class Proibido(Exception):
    pass


class Falha(Exception):
    pass


class Invalido(Exception):
    pass


def separar_destino(alvo, padrao):
    """'host:porta' ou 'host' -> (host, porta). Recusa IPv6 literal sem colchetes, usuário e vazio."""
    if alvo.startswith("["):
        fim = alvo.find("]")
        if fim < 0:
            raise Invalido("destino inválido")
        host, resto = alvo[1:fim], alvo[fim + 1:]
        if resto and not resto.startswith(":"):
            raise Invalido("destino inválido")
        porta_txt = resto[1:]
    elif alvo.count(":") > 1:
        raise Invalido("destino inválido")
    else:
        host, _, porta_txt = alvo.partition(":")
    if not host or "@" in host or any(c in host for c in " /\\?#\r\n\t"):
        raise Invalido("destino inválido")
    if porta_txt:
        if not porta_txt.isdigit() or int(porta_txt) > 65535:
            raise Invalido("porta inválida")
        porta = int(porta_txt)
    else:
        porta = padrao
    return host, porta


async def ler_cabecalhos(leitor):
    total = 0
    cabecalhos = []
    while True:
        linha = await asyncio.wait_for(leitor.readline(), TEMPO_CABECALHO)
        total += len(linha)
        if total > LIMITE_CABECALHO or len(cabecalhos) > MAX_CABECALHOS:
            raise Invalido("cabeçalho grande demais")
        if linha in (b"\r\n", b"\n"):
            return cabecalhos
        if not linha:
            raise Invalido("conexão fechada no cabeçalho")
        if b":" not in linha:
            raise Invalido("cabeçalho inválido")
        nome, _, valor = linha.decode("latin-1").partition(":")
        cabecalhos.append((nome.strip(), valor.strip()))


async def responder(escritor, codigo, texto):
    corpo = (texto + "\n").encode("utf-8")
    escritor.write(("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n"
                    "Connection: close\r\n\r\n" % (codigo, texto, len(corpo))).encode("latin-1") + corpo)
    try:
        await escritor.drain()
    except OSError:
        pass


async def copiar(origem, destino):
    try:
        while True:
            dados = await asyncio.wait_for(origem.read(65536), TEMPO_OCIOSO)
            if not dados:
                break
            destino.write(dados)
            await destino.drain()
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            destino.close()
        except OSError:
            pass


async def encaminhar(leitor_a, escritor_a, leitor_b, escritor_b):
    tarefas = [asyncio.ensure_future(copiar(leitor_a, escritor_b)), asyncio.ensure_future(copiar(leitor_b, escritor_a))]
    try:
        # Quando um lado termina (resposta completa ou cliente que fechou), o outro não tem mais o que fazer.
        await asyncio.wait(tarefas, timeout=TEMPO_MAXIMO, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tarefas:
            t.cancel()


async def tratar(leitor, escritor, politica, limite):
    async with limite:
        destino = None
        try:
            linha = await asyncio.wait_for(leitor.readline(), TEMPO_CABECALHO)
            partes = linha.decode("latin-1").strip().split(" ")
            if len(partes) != 3 or not partes[2].startswith("HTTP/"):
                raise Invalido("requisição inválida")
            metodo, alvo = partes[0].upper(), partes[1]
            cabecalhos = await ler_cabecalhos(leitor)
            nomes = {n.lower() for n, _ in cabecalhos}
            if metodo == "CONNECT":
                host, porta = separar_destino(alvo, 443)
                leitor_b, escritor_b = await politica.abrir(host, porta)
                destino = escritor_b
                escritor.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await escritor.drain()
                await encaminhar(leitor, escritor, leitor_b, escritor_b)
                return
            if metodo not in ("GET", "HEAD"):
                await responder(escritor, 405, "método não permitido")
                return
            if not alvo.lower().startswith("http://"):
                raise Invalido("só http:// em forma absoluta")
            if "transfer-encoding" in nomes or any(n.lower() == "content-length" and v not in ("", "0") for n, v in cabecalhos):
                raise Invalido("corpo não permitido")
            resto = alvo[len("http://"):]
            fim = len(resto)
            for c in "/?#":
                i = resto.find(c)
                if i >= 0:
                    fim = min(fim, i)
            autoridade, caminho = resto[:fim], resto[fim:]
            host, porta = separar_destino(autoridade, 80)
            if not caminho.startswith("/"):
                caminho = "/" + caminho
            leitor_b, escritor_b = await politica.abrir(host, porta)
            destino = escritor_b
            saida = ["%s %s HTTP/1.1" % (metodo, caminho), "Host: %s" % autoridade]
            saida += ["%s: %s" % (n, v) for n, v in cabecalhos if n.lower() not in SOMENTE_MULTISSALTO]
            saida.append("Connection: close")
            escritor_b.write(("\r\n".join(saida) + "\r\n\r\n").encode("latin-1", "replace"))
            await escritor_b.drain()
            await encaminhar(leitor, escritor, leitor_b, escritor_b)
        except Proibido as erro:
            sys.stderr.write("negado: %s\n" % erro)
            await responder(escritor, 403, "destino não permitido")
        except Falha as erro:
            sys.stderr.write("falha: %s\n" % erro)
            await responder(escritor, 502, "destino indisponível")
        except (Invalido, asyncio.TimeoutError, UnicodeError, ValueError):
            await responder(escritor, 400, "requisição inválida")
        except OSError:
            pass
        finally:
            for e in (destino, escritor):
                if e is not None:
                    try:
                        e.close()
                    except OSError:
                        pass


async def servir(host, porta, politica=None):
    politica = politica or Politica()
    limite = asyncio.Semaphore(MAX_CONEXOES)

    async def entrada(leitor, escritor):
        await tratar(leitor, escritor, politica, limite)

    return await asyncio.start_server(entrada, host, porta)


async def principal_async(args):
    host, _, porta = args.escutar.rpartition(":")
    servidor = await servir(host or "0.0.0.0", int(porta))
    async with servidor:
        await servidor.serve_forever()


def principal(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--escutar", default=ESCUTAR_PADRAO, help="endereço:porta (padrão %(default)s)")
    args = ap.parse_args(argv)
    try:
        asyncio.run(principal_async(args))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(principal())
