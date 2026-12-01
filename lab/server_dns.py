"""Servidor DNS didático autoritativo para ``demo.lab.`` em UDP/53."""

from __future__ import annotations

import argparse
import ipaddress
import socket
import threading

from dnslib import A, DNSHeader, DNSRecord, QTYPE, RCODE, RR


def criar_resposta(dados: bytes, ip_resposta: str) -> bytes:
    consulta = DNSRecord.parse(dados)
    resposta = consulta.reply()
    if len(consulta.questions) != 1:
        resposta.header.rcode = RCODE.FORMERR
        return resposta.pack()
    pergunta = consulta.questions[0]
    nome = str(pergunta.qname).lower()
    if nome == "demo.lab." and pergunta.qtype == QTYPE.A:
        resposta.add_answer(RR(pergunta.qname, QTYPE.A, rdata=A(ip_resposta), ttl=60))
    else:
        resposta.header.rcode = RCODE.NXDOMAIN
    return resposta.pack()


def servir_dns(
    bind: str,
    ip_resposta: str,
    porta: int = 53,
    parar: threading.Event | None = None,
) -> None:
    ipaddress.IPv4Address(bind)
    ipaddress.IPv4Address(ip_resposta)
    parar = parar or threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((bind, porta))
        sock.settimeout(0.5)
        print(f"[*] DNS em {bind}:{porta}/UDP: demo.lab. -> {ip_resposta}")
        while not parar.is_set():
            try:
                dados, cliente = sock.recvfrom(4096)
            except socket.timeout:
                continue
            try:
                resposta = criar_resposta(dados, ip_resposta)
                sock.sendto(resposta, cliente)
            except Exception as erro:
                print(f"[!] Consulta DNS inválida de {cliente[0]}: {erro}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True, help="IPv4 conhecido da máquina B")
    parser.add_argument("--answer", help="IPv4 devolvido para demo.lab (padrão: --bind)")
    parser.add_argument("--port", type=int, default=53, help="porta UDP (padrão: 53)")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port deve estar entre 1 e 65535")
    try:
        servir_dns(args.bind, args.answer or args.bind, args.port)
    except KeyboardInterrupt:
        print("\n[*] Servidor DNS encerrado pelo usuário.")
    except (OSError, ValueError) as erro:
        parser.exit(1, f"Erro ao iniciar DNS: {erro}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
