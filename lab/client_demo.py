"""Cliente controlado que gera somente DNS e HTTP para uma máquina autorizada."""

from __future__ import annotations

import argparse
import ipaddress
import json
import secrets
import socket
import time

from dnslib import DNSRecord, QTYPE, RCODE


def consultar_dns(dominio: str, ip_dns: str, porta: int = 53, timeout: float = 3.0) -> str:
    consulta = DNSRecord.question(dominio, "A")
    consulta.header.id = secrets.randbelow(65536)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        # UDP conectado restringe respostas ao servidor explicitamente informado.
        sock.connect((ip_dns, porta))
        sock.send(consulta.pack())
        dados = sock.recv(4096)
    resposta = DNSRecord.parse(dados)
    if resposta.header.id != consulta.header.id:
        raise RuntimeError("resposta DNS com identificador inesperado")
    if resposta.header.rcode != RCODE.NOERROR:
        raise RuntimeError(f"servidor DNS retornou {RCODE[resposta.header.rcode]}")
    for registro in resposta.rr:
        if registro.rtype == QTYPE.A:
            return str(registro.rdata)
    raise RuntimeError(f"resposta DNS não contém registro A para {dominio}")


def enviar_http(ip_destino: str, requisicao: bytes, porta: int = 80, timeout: float = 3.0) -> str:
    partes: list[bytes] = []
    with socket.create_connection((ip_destino, porta), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(requisicao)
        while True:
            trecho = sock.recv(4096)
            if not trecho:
                break
            partes.append(trecho)
            if sum(map(len, partes)) > 64 * 1024:
                raise RuntimeError("resposta HTTP excedeu o limite de 64 KiB")
    resposta = b"".join(partes).decode("utf-8", errors="replace")
    if not resposta:
        raise RuntimeError("servidor HTTP encerrou sem responder")
    return resposta.splitlines()[0]


def executar(ip_servidor: str, porta_dns: int = 53, porta_http: int = 80, timeout: float = 3.0) -> None:
    ipaddress.IPv4Address(ip_servidor)
    ip_resolvido = consultar_dns("demo.lab.", ip_servidor, porta_dns, timeout)
    if ip_resolvido != ip_servidor:
        raise RuntimeError(
            f"demo.lab resolveu para {ip_resolvido}, diferente do servidor autorizado {ip_servidor}"
        )
    print(f"[Cliente A] DNS OK: demo.lab. -> {ip_resolvido}")
    time.sleep(0.2)
    get = b"GET / HTTP/1.1\r\nHost: demo.lab\r\nConnection: close\r\n\r\n"
    print(f"[Cliente A] GET: {enviar_http(ip_resolvido, get, porta_http, timeout)}")
    corpo = json.dumps({"mensagem": "Teste de Redes", "origem": "Cliente A"}).encode()
    post = (
        b"POST /echo HTTP/1.1\r\nHost: demo.lab\r\nContent-Type: application/json\r\n"
        + f"Content-Length: {len(corpo)}\r\n".encode("ascii")
        + b"Connection: close\r\n\r\n"
        + corpo
    )
    print(f"[Cliente A] POST: {enviar_http(ip_resolvido, post, porta_http, timeout)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, help="IPv4 conhecido e autorizado da máquina B")
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--timeout", type=float, default=3.0)
    args = parser.parse_args(argv)
    if not 1 <= args.dns_port <= 65535 or not 1 <= args.http_port <= 65535:
        parser.error("portas devem estar entre 1 e 65535")
    if not 0 < args.timeout <= 10:
        parser.error("--timeout deve ser maior que zero e no máximo 10 segundos")
    try:
        executar(args.server, args.dns_port, args.http_port, args.timeout)
    except (ValueError, RuntimeError, socket.timeout, ConnectionResetError, OSError) as erro:
        parser.exit(1, f"Demonstração interrompida: {erro}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
