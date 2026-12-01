"""Integração controlada: somente pacotes sintéticos, arquivos temporários e mocks."""

import ipaddress
import os
import tempfile
import unittest
from unittest.mock import patch

from dnslib import DNSRecord, RCODE
from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, IPv6, Raw, TCP, UDP, wrpcap

from lab import client_demo, server_dns
from src.sniffer import extrair_aplicacao, extrair_cabecalhos, iniciar_sniffer
from tools import netprobe


class TestSnifferSintetico(unittest.TestCase):
    def setUp(self):
        arquivo = tempfile.NamedTemporaryFile(delete=False, suffix=".pcap")
        arquivo.close()
        self.arquivo_pcap = arquivo.name
        self.pacotes = [
            Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/IP(src="192.0.2.10", dst="192.0.2.20", ttl=64)/UDP(sport=53000, dport=53)/DNS(id=1, qd=DNSQR(qname="demo.lab")),
            Ether(src="02:00:00:00:00:20", dst="02:00:00:00:00:10")/IP(src="192.0.2.20", dst="192.0.2.10", ttl=63)/UDP(sport=53, dport=53000)/DNS(id=1, qr=1, qd=DNSQR(qname="demo.lab"), an=DNSRR(rrname="demo.lab", rdata="192.0.2.20")),
            Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/IP(src="192.0.2.10", dst="192.0.2.20")/TCP(sport=50000, dport=80, seq=1, flags="PA")/Raw(load=b"GET / HTTP/1.1\r\nHost: demo.lab\r\n\r\n"),
            Ether(src="02:00:00:00:00:20", dst="02:00:00:00:00:10")/IP(src="192.0.2.20", dst="192.0.2.10")/TCP(sport=80, dport=50000, seq=1, flags="PA")/Raw(load=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"),
            Ether(src="02:00:00:00:00:20", dst="02:00:00:00:00:10")/IP(src="192.0.2.20", dst="192.0.2.10")/TCP(sport=80, dport=50000, flags="A"),
            Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/IPv6(src="2001:db8::1", dst="2001:db8::2", hlim=60)/UDP(sport=53001, dport=53)/DNS(id=2, qd=DNSQR(qname="demo.lab")),
        ]
        wrpcap(self.arquivo_pcap, self.pacotes)

    def tearDown(self):
        os.remove(self.arquivo_pcap)

    def test_cabecalhos_ipv4_e_ipv6(self):
        ipv4 = extrair_cabecalhos(self.pacotes[2])
        self.assertEqual(ipv4["ttl"], 64)
        self.assertEqual(ipv4["dport"], 80)
        ipv6 = extrair_cabecalhos(self.pacotes[5])
        self.assertEqual(ipv6["ttl"], 60)
        self.assertEqual(ipv6["campo_vida_nome"], "Hop Limit")

    def test_aplicacao_http_dns_e_binario(self):
        self.assertEqual(extrair_aplicacao(self.pacotes[0])["servico"], "DNS Query")
        self.assertIn("192.0.2.20", extrair_aplicacao(self.pacotes[1])["detalhe"])
        self.assertEqual(extrair_aplicacao(self.pacotes[2])["servico"], "HTTP Request")
        binario = Ether()/IP()/TCP(dport=80)/Raw(load=b"\xff\x00\x01\x02")
        self.assertIn("binária", extrair_aplicacao(binario)["detalhe"])

    def test_pipeline_pcap_sem_captura_ao_vivo(self):
        resultado = iniciar_sniffer(arquivo_pcap=self.arquivo_pcap)
        self.assertEqual(len(resultado), 6)

    def test_limites_sniffer(self):
        for quantidade, duracao in ((0, 30), (20, 0), (1001, 30), (20, 301)):
            with self.subTest(quantidade=quantidade, duracao=duracao):
                with self.assertRaises(ValueError):
                    iniciar_sniffer(qtd_pacotes=quantidade, timeout=duracao)


class TestLimitesInventario(unittest.TestCase):
    def test_recusa_mais_de_16_hosts(self):
        with self.assertRaisesRegex(ValueError, "limite obrigatório"):
            netprobe.validar_configuracao("192.0.2.0/27", "0.5", "80", "80")

    def test_valida_ipv4_timeout_e_portas(self):
        casos = [
            ("2001:db8::/124", "0.5", "80", "80"),
            ("192.0.2.0/28", "0", "80", "80"),
            ("192.0.2.0/28", "0.5", "100", "80"),
            ("192.0.2.0/28", "0.5", "1", "300"),
        ]
        for caso in casos:
            with self.subTest(caso=caso), self.assertRaises(ValueError):
                netprobe.validar_configuracao(*caso)

    @patch("tools.netprobe.varredura_portas_syn_lote", return_value=[80])
    @patch("tools.netprobe.varredura_arp_lote", return_value={"192.0.2.2": "aa:bb:cc:dd:ee:ff"})
    @patch("tools.netprobe.varredura_icmp_lote", return_value={"192.0.2.1"})
    @patch("tools.netprobe.obter_ip_e_mac_locais", return_value=(None, None))
    def test_fluxo_com_mocks(self, _local, icmp, arp, portas):
        config = netprobe.ConfiguracaoInventario(ipaddress.ip_network("192.0.2.0/30"), 0.1, 80, 81)
        linhas = netprobe.executar_inventario(config)
        self.assertEqual(len(linhas), 2)
        self.assertTrue(icmp.called and arp.called)
        self.assertEqual(portas.call_count, 2)

    @patch("tools.netprobe.varredura_icmp_lote")
    def test_prazo_expirado_interrompe_antes_da_sonda(self, icmp):
        config = netprobe.ConfiguracaoInventario(ipaddress.ip_network("192.0.2.0/30"), 0.1, 80, 80)
        controle = netprobe.ControleExecucao()
        controle.fim = controle.inicio
        self.assertEqual(netprobe.executar_inventario(config, controle), [])
        icmp.assert_not_called()


class TestDemonstracao(unittest.TestCase):
    def test_resposta_dns_sintetica(self):
        consulta = DNSRecord.question("demo.lab.", "A")
        resposta = DNSRecord.parse(server_dns.criar_resposta(consulta.pack(), "192.0.2.20"))
        self.assertEqual(str(resposta.rr[0].rdata), "192.0.2.20")
        outra = DNSRecord.question("outro.lab.", "A")
        nxdomain = DNSRecord.parse(server_dns.criar_resposta(outra.pack(), "192.0.2.20"))
        self.assertEqual(nxdomain.header.rcode, RCODE.NXDOMAIN)

    @patch("lab.client_demo.enviar_http", side_effect=["HTTP/1.1 200 OK", "HTTP/1.1 200 OK"])
    @patch("lab.client_demo.consultar_dns", return_value="192.0.2.20")
    def test_cliente_independente_do_inventario(self, dns, http):
        client_demo.executar("192.0.2.20", timeout=0.1)
        dns.assert_called_once()
        self.assertEqual(http.call_count, 2)

    @patch("lab.client_demo.consultar_dns", return_value="192.0.2.99")
    def test_cliente_recusa_redirecionamento_dns(self, _dns):
        with self.assertRaisesRegex(RuntimeError, "diferente do servidor autorizado"):
            client_demo.executar("192.0.2.20", timeout=0.1)


if __name__ == "__main__":
    unittest.main()
