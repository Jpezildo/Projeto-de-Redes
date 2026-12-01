"""Inventário ativo limitado e captura HTTP/DNS para laboratório autorizado.

O inventário é deliberadamente pequeno: no máximo 16 endereços, 256 portas por
host e 30 segundos no total. A demonstração HTTP/DNS pode ser executada sem ele.
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

# Permite tanto ``python tools/netprobe.py`` quanto ``python -m tools.netprobe``.
RAIZ_PROJETO = Path(__file__).resolve().parents[1]
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from scapy.all import ARP, ICMP, IP, TCP, Ether, conf, get_if_hwaddr, send, sr, srp
from tabulate import tabulate

from src.sniffer import iniciar_sniffer, listar_interfaces

MAX_ENDERECOS = 16
MAX_PORTAS = 256
PRAZO_GLOBAL_SEGUNDOS = 30.0
TIMEOUT_MAXIMO_SEGUNDOS = 5.0


class LimiteOperacaoAtingido(RuntimeError):
    """Indica cancelamento, prazo global ou outro limite operacional."""


@dataclass(frozen=True)
class ConfiguracaoInventario:
    rede: ipaddress.IPv4Network
    timeout: float
    porta_inicial: int
    porta_final: int
    mostrar_offline: bool = False

    @property
    def hosts(self) -> list[str]:
        return [str(ip) for ip in self.rede.hosts()]


class ControleExecucao:
    """Prazo monotônico e sinal cooperativo de cancelamento."""

    def __init__(self, prazo_segundos: float = PRAZO_GLOBAL_SEGUNDOS):
        self.inicio = time.monotonic()
        self.fim = self.inicio + prazo_segundos
        self.cancelado = threading.Event()

    def restante(self) -> float:
        return max(0.0, self.fim - time.monotonic())

    def verificar(self) -> None:
        if self.cancelado.is_set():
            raise LimiteOperacaoAtingido("operação cancelada")
        if self.restante() <= 0:
            raise LimiteOperacaoAtingido(
                f"prazo global de {PRAZO_GLOBAL_SEGUNDOS:.0f} segundos atingido"
            )

    def limitar_timeout(self, solicitado: float) -> float:
        self.verificar()
        return max(0.01, min(solicitado, self.restante()))


def validar_configuracao(
    rede_texto: str,
    timeout_texto: str,
    porta_inicial_texto: str,
    porta_final_texto: str,
    mostrar_offline: bool = False,
) -> ConfiguracaoInventario:
    """Valida tudo antes que qualquer pacote seja enviado."""
    try:
        rede = ipaddress.ip_network(rede_texto, strict=False)
    except ValueError as erro:
        raise ValueError(f"rede inválida: {erro}") from erro
    if not isinstance(rede, ipaddress.IPv4Network):
        raise ValueError("somente redes IPv4 são aceitas")

    quantidade = sum(1 for _ in rede.hosts())
    if quantidade == 0:
        raise ValueError("a rede não contém endereços utilizáveis")
    if quantidade > MAX_ENDERECOS:
        raise ValueError(
            f"escopo recusado: {quantidade} endereços; limite obrigatório: {MAX_ENDERECOS}"
        )

    try:
        timeout = float(timeout_texto)
        porta_inicial = int(porta_inicial_texto)
        porta_final = int(porta_final_texto)
    except ValueError as erro:
        raise ValueError("timeout e portas devem ser numéricos") from erro
    if not 0 < timeout <= TIMEOUT_MAXIMO_SEGUNDOS:
        raise ValueError(
            f"timeout deve ser maior que zero e no máximo {TIMEOUT_MAXIMO_SEGUNDOS:g} segundos"
        )
    if not 1 <= porta_inicial <= porta_final <= 65535:
        raise ValueError("faixa de portas deve estar entre 1 e 65535 e em ordem crescente")
    quantidade_portas = porta_final - porta_inicial + 1
    if quantidade_portas > MAX_PORTAS:
        raise ValueError(
            f"faixa recusada: {quantidade_portas} portas; limite obrigatório: {MAX_PORTAS}"
        )
    return ConfiguracaoInventario(
        rede, timeout, porta_inicial, porta_final, mostrar_offline
    )


def verificar_privilegios() -> bool:
    if sys.platform.startswith("win"):
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def obter_ip_e_mac_locais() -> tuple[str | None, str | None]:
    """Obtém dados da rota local sem enviar uma sonda de aplicação."""
    try:
        interface, ip_local, _ = conf.route.route("192.0.2.1")
        ip_local = ip_local if ip_local and ip_local != "0.0.0.0" else None
    except Exception:
        interface, ip_local = conf.iface, None
    try:
        mac = get_if_hwaddr(interface)
        mac_local = mac.lower() if mac and mac != "00:00:00:00:00:00" else None
    except Exception:
        mac_local = None
    return ip_local, mac_local


def varredura_icmp_lote(
    hosts: list[str], timeout: float, controle: ControleExecucao
) -> set[str]:
    controle.verificar()
    respostas, _ = sr(
        [IP(dst=ip) / ICMP() for ip in hosts],
        timeout=controle.limitar_timeout(timeout),
        inter=0.002,
        verbose=0,
    )
    controle.verificar()
    return {
        recebido[IP].src
        for _, recebido in respostas
        if recebido.haslayer(IP)
        and recebido.haslayer(ICMP)
        and recebido[ICMP].type == 0
    }


def varredura_arp_lote(
    rede: ipaddress.IPv4Network, timeout: float, controle: ControleExecucao
) -> dict[str, str]:
    controle.verificar()
    respostas, _ = srp(
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(rede)),
        timeout=controle.limitar_timeout(timeout),
        verbose=0,
    )
    controle.verificar()
    return {
        recebido.psrc: recebido.hwsrc.lower()
        for _, recebido in respostas
        if recebido.psrc and recebido.hwsrc
    }


def consultar_cache_arp_so(ip: str) -> str | None:
    """Consulta apenas o MAC de um host já confirmado por ICMP.

    Uma entrada em cache nunca é usada, isoladamente, para afirmar que o host
    está online.
    """
    if sys.platform.startswith("win"):
        executavel = shutil.which("arp")
        comando = [executavel, "-a", ip] if executavel else None
    else:
        executavel = shutil.which("ip")
        comando = [executavel, "neigh", "show", ip] if executavel else None
    if not comando:
        return None
    try:
        resultado = subprocess.run(
            comando, capture_output=True, text=True, timeout=2, check=False
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    padrao = rf"\b{re.escape(ip)}\b[^\r\n]*?(([0-9a-fA-F]{{2}}[:-]){{5}}[0-9a-fA-F]{{2}})"
    correspondencia = re.search(padrao, resultado)
    return correspondencia.group(1).replace("-", ":").lower() if correspondencia else None


def varredura_portas_syn_lote(
    ip: str,
    porta_inicial: int,
    porta_final: int,
    timeout: float,
    controle: ControleExecucao,
) -> list[int]:
    controle.verificar()
    portas = list(range(porta_inicial, porta_final + 1))
    respostas, _ = sr(
        IP(dst=ip) / TCP(dport=portas, flags="S"),
        timeout=controle.limitar_timeout(timeout),
        inter=0.001,
        verbose=0,
    )
    abertas = sorted(
        {
            int(recebido[TCP].sport)
            for _, recebido in respostas
            if recebido.haslayer(TCP) and int(recebido[TCP].flags) & 0x12 == 0x12
        }
    )
    for porta in abertas:
        controle.verificar()
        send(IP(dst=ip) / TCP(dport=porta, flags="R"), verbose=0)
    return abertas


def executar_inventario(
    configuracao: ConfiguracaoInventario | None = None,
    controle: ControleExecucao | None = None,
) -> list[list[object]]:
    """Executa inventário limitado e retorna as linhas mostradas na tabela."""
    if configuracao is None:
        try:
            configuracao = validar_configuracao(
                input("[?] Rede IPv4 autorizada (máximo 16 endereços; ex.: 192.0.2.0/28): ").strip(),
                input("[?] Timeout Ping/ARP em segundos [0.5]: ").strip() or "0.5",
                input("[?] Porta inicial [80]: ").strip() or "80",
                input("[?] Porta final [80]: ").strip() or "80",
                input("[?] Exibir endereços sem resposta? (s/N): ").strip().lower() == "s",
            )
        except ValueError as erro:
            print(f"[!] Entrada recusada antes de iniciar a rede: {erro}")
            return []

    controle = controle or ControleExecucao()
    ip_local, mac_local = obter_ip_e_mac_locais()
    hosts = configuracao.hosts
    print(
        f"[*] Inventário autorizado: {len(hosts)} endereço(s), "
        f"{configuracao.porta_final - configuracao.porta_inicial + 1} porta(s), "
        f"prazo global {PRAZO_GLOBAL_SEGUNDOS:.0f}s."
    )
    try:
        controle.verificar()
        icmp = varredura_icmp_lote(hosts, configuracao.timeout, controle)
        arp = varredura_arp_lote(configuracao.rede, configuracao.timeout, controle)
        ativos: list[dict[str, str]] = []
        offline: list[str] = []
        for ip in hosts:
            controle.verificar()
            if ip == ip_local:
                dispositivo = {"ip": ip, "mac": mac_local or arp.get(ip) or "Interface local", "status": "Online (host local)"}
            elif ip in icmp:
                dispositivo = {"ip": ip, "mac": arp.get(ip) or consultar_cache_arp_so(ip) or "Desconhecido", "status": "Online (ICMP)"}
            elif ip in arp:
                dispositivo = {"ip": ip, "mac": arp[ip], "status": "Online (ARP)"}
            else:
                dispositivo = None
                offline.append(ip)
            if dispositivo:
                ativos.append(dispositivo)
            print(f"    {ip}: {dispositivo['status'] if dispositivo else 'Sem resposta'}")

        linhas: list[list[object]] = []
        for dispositivo in ativos:
            portas = varredura_portas_syn_lote(
                dispositivo["ip"],
                configuracao.porta_inicial,
                configuracao.porta_final,
                min(configuracao.timeout, 0.8),
                controle,
            )
            linhas.append([
                dispositivo["ip"], dispositivo["mac"], dispositivo["status"],
                ", ".join(map(str, portas)) or "Nenhuma detectada",
            ])
        if configuracao.mostrar_offline:
            linhas.extend([[ip, "-", "Sem resposta", "-"] for ip in offline])
        # ``github`` usa apenas caracteres ASCII e funciona também em consoles
        # Windows antigos cuja página de código não representa box drawing.
        print(tabulate(linhas, headers=["IP", "MAC", "Status", "Portas"], tablefmt="github"))
        print(f"[*] Inventário concluído em {time.monotonic() - controle.inicio:.1f}s.")
        return linhas
    except LimiteOperacaoAtingido as erro:
        controle.cancelado.set()
        print(f"[!] Inventário interrompido com segurança: {erro}.")
        return []
    except KeyboardInterrupt:
        controle.cancelado.set()
        print("\n[!] Inventário cancelado pelo usuário; operações pendentes foram interrompidas.")
        return []
    except Exception as erro:
        controle.cancelado.set()
        print(
            f"[!] Inventário interrompido por falha local: {erro}. "
            "Execute diagnostico.py e verifique Npcap/libpcap e permissões."
        )
        return []


def executar_modulo_sniffer() -> None:
    interfaces = listar_interfaces()
    for indice, (_, descricao) in enumerate(interfaces):
        print(f"  [{indice}] {descricao}")
    escolha = input("[?] Índice da interface (Enter usa o padrão do sistema): ").strip()
    interface = None
    if escolha:
        if not escolha.isdigit() or int(escolha) >= len(interfaces):
            print("[!] Interface inválida; captura cancelada.")
            return
        interface = interfaces[int(escolha)][0]
    try:
        quantidade = int(input("[?] Máximo de pacotes [20]: ").strip() or "20")
        duracao = int(input("[?] Duração máxima em segundos [30]: ").strip() or "30")
        if not 1 <= quantidade <= 1000 or not 1 <= duracao <= 300:
            raise ValueError
    except ValueError:
        print("[!] Use 1–1000 pacotes e 1–300 segundos; captura cancelada.")
        return
    try:
        iniciar_sniffer(interface=interface, qtd_pacotes=quantidade, timeout=duracao)
    except KeyboardInterrupt:
        print("\n[!] Captura cancelada pelo usuário.")
    except Exception as erro:
        print(
            f"[!] Captura indisponível: {erro}. "
            "Execute diagnostico.py e verifique Npcap/libpcap, interface e permissões."
        )


def main() -> int:
    print("NETPROBE — use somente em rede pequena, conhecida e autorizada")
    print("  [1] Inventário limitado (máx. 16 endereços / 30s)")
    print("  [2] Captura HTTP TCP/80 e DNS UDP/53")
    opcao = input("[?] Opção: ").strip()
    if opcao == "1":
        if not verificar_privilegios():
            print("[!] Raw sockets podem exigir Administrador/root; nenhuma permissão será alterada.")
        executar_inventario()
        return 0
    if opcao == "2":
        executar_modulo_sniffer()
        return 0
    print("[!] Opção inválida. A demonstração HTTP/DNS não depende do inventário.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
