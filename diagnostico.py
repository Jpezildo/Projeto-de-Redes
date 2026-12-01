"""Diagnóstico local somente leitura; não altera rede, firewall ou permissões."""

from __future__ import annotations

import ctypes.util
import importlib
from importlib.metadata import PackageNotFoundError, version
import platform
import shutil
import socket
import subprocess
import sys

DEPENDENCIAS = ("flask", "requests", "dnslib", "scapy", "tabulate")


def estado_porta(tipo: int, porta: int) -> str:
    protocolo = "TCP" if tipo == socket.SOCK_STREAM else "UDP"
    with socket.socket(socket.AF_INET, tipo) as sock:
        try:
            sock.bind(("127.0.0.1", porta))
        except PermissionError:
            return f"AVISO: {protocolo}/{porta} exige permissão para bind"
        except OSError as erro:
            return f"ERRO: {protocolo}/{porta} indisponível ({erro})"
    return f"OK: {protocolo}/{porta} disponível em loopback"


def verificar_captura() -> str:
    if sys.platform.startswith("win"):
        try:
            resultado = subprocess.run(
                ["sc.exe", "query", "npcap"], capture_output=True, text=True, timeout=3
            )
        except OSError:
            return "AVISO: não foi possível consultar o serviço Npcap"
        if resultado.returncode == 0 and "RUNNING" in resultado.stdout:
            return "OK: serviço Npcap está em execução"
        return "AVISO: Npcap não foi confirmado; instale/repare pelo instalador oficial do Wireshark"
    if ctypes.util.find_library("pcap"):
        return "OK: libpcap localizada"
    return "AVISO: libpcap não localizada; instale o pacote da sua distribuição"


def main() -> int:
    problemas = 0
    print(f"Python: {platform.python_version()} — {sys.executable}")
    if sys.version_info < (3, 11):
        print("ERRO: use Python 3.11+ e recrie .venv com setup.ps1/setup.sh")
        problemas += 1
    else:
        print("OK: versão mínima atendida")
    for nome in DEPENDENCIAS:
        try:
            importlib.import_module(nome)
            try:
                versao = version(nome)
            except PackageNotFoundError:
                versao = "instalada"
            print(f"OK: {nome} ({versao})")
        except Exception as erro:
            print(f"ERRO: {nome} indisponível ({erro}); execute o script de setup")
            problemas += 1
    print(verificar_captura())
    try:
        from scapy.all import get_if_list
        interfaces = get_if_list()
        print(f"Interfaces: {len(interfaces)} detectada(s)")
        for interface in interfaces:
            print(f"  - {interface}")
    except Exception as erro:
        print(f"AVISO: interfaces não puderam ser listadas ({erro})")
    print(estado_porta(socket.SOCK_STREAM, 80))
    print(estado_porta(socket.SOCK_DGRAM, 53))
    print("Módulos:")
    print("  HTTP: Flask + TCP/80 livre (ou use 8080 em loopback)")
    print("  DNS: dnslib + UDP/53 livre")
    print("  Sniffer/NetProbe: Scapy + Npcap/libpcap + permissão de captura")
    print("  Cliente: dnslib + IPv4 explícito da máquina autorizada")
    if shutil.which("tshark"):
        print("OK: tshark encontrado")
    else:
        print("INFO: tshark não encontrado; Wireshark é dependência externa opcional")
    print(f"Diagnóstico concluído com {problemas} erro(s) de ambiente Python.")
    return 1 if problemas else 0


if __name__ == "__main__":
    raise SystemExit(main())
