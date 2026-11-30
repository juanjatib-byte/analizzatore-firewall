from ipaddress import IPv4Network as Rete
from analizzatore.modello import PortRange, Rule
from analizzatore.lettori.iptables import parse_iptables
from analizzatore.controlli import (
    check_f1_oscurate,
    check_f2_conflitto,
    check_f3_ridondante,
    check_f4_permissive,
    check_f5_servizi_pericolosi,
    check_f7_default_open,
)
def test_f1_detecta_regla_oscurata():
    r1 = Rule(id="1", line_num=5, chain="FORWARD", action="ACCEPT", src_ips=[Rete("10.0.0.0/8")], protocol="tcp", dst_ports=[PortRange(443, 443)])
    r2 = Rule(id="2", line_num=9, chain="FORWARD", action="ACCEPT", src_ips=[Rete("10.1.2.3/32")], protocol="tcp", dst_ports=[PortRange(443, 443)])
    res = check_f1_oscurate([r1, r2])
    assert len(res) == 1
    assert res[0].code == "F1"
    assert res[0].line_num == 9
    assert res[0].caused_by == [5]
def test_f1_no_salta_si_accion_es_opuesta():
    r1 = Rule(id="1", line_num=3, chain="FORWARD", action="DROP", src_ips=[Rete("10.0.0.0/8")])
    r2 = Rule(id="2", line_num=7, chain="FORWARD", action="ACCEPT", src_ips=[Rete("10.1.1.1/32")])
    assert check_f1_oscurate([r1, r2]) == []
def test_f4_detecta_any_any():
    r = Rule(id="1", line_num=4, chain="FORWARD", action="ACCEPT")
    res = check_f4_permissive([r])
    assert len(res) == 1
    assert res[0].code == "F4"
def test_f4_detecta_interfaz_externa_a_interna():
    r = Rule(id="1", line_num=6, chain="FORWARD", action="ACCEPT", in_iface="eth0", out_iface="eth1")
    res = check_f4_permissive([r], untrusted_ifaces=["eth0"], trusted_ifaces=["eth1"])
    assert len(res) == 1
    assert res[0].code == "F4"
def test_f7_detecta_politica_accept_sin_cierre():
    res = check_f7_default_open([], {"FORWARD": ("ACCEPT", 3)})
    assert len(res) == 1
    assert res[0].code == "F7"
    assert res[0].line_num == 3
def test_f7_ok_con_regla_final_drop():
    cierre = Rule(id="1", line_num=10, chain="FORWARD", action="DROP")
    res = check_f7_default_open([cierre], {"FORWARD": ("ACCEPT", 3)})
    assert res == []
def test_f2_detecta_conflicto():
    r1 = Rule(id="1", line_num=4, chain="FORWARD", action="DROP", src_ips=[Rete("10.0.0.0/8")], protocol="tcp", dst_ports=[PortRange(22, 22)])
    r2 = Rule(id="2", line_num=8, chain="FORWARD", action="ACCEPT", src_ips=[Rete("10.1.2.3/32")], protocol="tcp", dst_ports=[PortRange(22, 22)])
    res = check_f2_conflitto([r1, r2])
    assert len(res) == 1
    p = res[0]
    assert p.code == "F2"
    assert p.line_num == 8
    assert p.caused_by == list([4])
def test_f2_no_salta_si_misma_accion():
    r1 = Rule(id="1", line_num=4, chain="FORWARD", action="ACCEPT", src_ips=[Rete("10.0.0.0/8")])
    r2 = Rule(id="2", line_num=8, chain="FORWARD", action="ACCEPT", src_ips=[Rete("10.1.2.3/32")])
    assert check_f2_conflitto([r1, r2]) == []
def test_f3_detecta_regla_redundante_sin_bloqueo_en_medio():
    r1 = Rule(id="1", line_num=3, chain="FORWARD", action="ACCEPT", src_ips=[Rete("10.1.2.3/32")], protocol="tcp", dst_ports=[PortRange(80, 80)])
    r2 = Rule(id="2", line_num=7, chain="FORWARD", action="ACCEPT", src_ips=[Rete("10.0.0.0/8")], protocol="tcp", dst_ports=[PortRange(80, 80)])
    res = check_f3_ridondante([r1, r2])
    assert len(res) == 1
    p = res[0]
    assert p.code == "F3"
    assert p.line_num == 3
    assert p.caused_by == list([7])
def test_f3_no_salta_si_hay_drop_en_medio():
    r1 = Rule(id="1", line_num=3, chain="FORWARD", action="ACCEPT", src_ips=[Rete("10.1.2.3/32")])
    r_drop = Rule(id="2", line_num=5, chain="FORWARD", action="DROP", src_ips=[Rete("10.0.0.0/8")])
    r2 = Rule(id="3", line_num=7, chain="FORWARD", action="ACCEPT", src_ips=[Rete("10.0.0.0/8")])
    assert check_f3_ridondante([r1, r_drop, r2]) == []
def test_f5_detecta_rdp_expuesto_desde_internet():
    r = Rule(id="1", line_num=6, chain="FORWARD", action="ACCEPT", protocol="tcp", dst_ports=[PortRange(3389, 3389)])
    res = check_f5_servizi_pericolosi([r])
    assert len(res) == 1
    p = res[0]
    assert p.code == "F5"
    assert "RDP" in p.description
def test_f5_no_salta_si_origen_es_red_interna():
    r = Rule(id="1", line_num=6, chain="FORWARD", action="ACCEPT", src_ips=[Rete("10.0.0.0/8")], protocol="tcp", dst_ports=[PortRange(3389, 3389)])
    assert check_f5_servizi_pericolosi([r]) == []
def test_f4_ignora_loopback():
    r = Rule(id="1", line_num=5, chain="INPUT", action="ACCEPT", in_iface="lo")
    assert check_f4_permissive([r]) == []
def test_f4_ignora_established_related():
    r = Rule(id="1", line_num=6, chain="INPUT", action="ACCEPT", is_established=True)
    assert check_f4_permissive([r]) == []
def test_ctstate_new_established_no_se_ignora():
    config = """*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A FORWARD -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
-A FORWARD -s 10.1.0.0/16 -p tcp --dport 22 -j ACCEPT
COMMIT
"""
    regole, _, _ = parse_iptables(config)

    res_f4 = check_f4_permissive(regole)
    assert len(res_f4) == 1
    assert res_f4[0].code == "F4"
    assert res_f4[0].line_num == 5

    res_f1 = check_f1_oscurate(regole)
    assert len(res_f1) == 1
    assert res_f1[0].code == "F1"
    assert res_f1[0].line_num == 6
    assert res_f1[0].caused_by == [5]

def test_f5_ignora_loopback_y_established():
    r_lo = Rule(id="1", line_num=4, chain="INPUT", action="ACCEPT", in_iface="lo", protocol="tcp", dst_ports=[PortRange(3306, 3306)])
    r_est = Rule(id="2", line_num=5, chain="INPUT", action="ACCEPT", is_established=True, protocol="tcp", dst_ports=[PortRange(22, 22)])
    assert check_f5_servizi_pericolosi([r_lo, r_est]) == []


def test_negacion_no_produce_falsos_positivos():
    config = """*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
-A FORWARD ! -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT
-A FORWARD -s 10.1.0.0/16 -p tcp --dport 443 -j ACCEPT
COMMIT
"""
    regole, _, avvisi = parse_iptables(config)
    assert any("negazione" in a for a in avvisi)
    assert check_f1_oscurate(regole) == []
    assert check_f4_permissive(regole) == []

def test_f3_no_salta_si_hay_drop_parcial_en_medio():
    config = """*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
-A FORWARD -s 10.1.1.0/24 -d 10.9.9.9/32 -p tcp --dport 22 -j ACCEPT
-A FORWARD -s 10.1.1.5/32 -d 10.9.9.9/32 -p tcp --dport 22 -j DROP
-A FORWARD -s 10.0.0.0/8 -d 10.9.9.9/32 -p tcp --dport 22 -j ACCEPT
COMMIT
"""
    regole, _, _ = parse_iptables(config)
    assert check_f3_ridondante(regole) == []

def test_f5_detecta_todas_las_puertas_tcp_hacia_un_servidor():
    config = """*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
-A FORWARD -i eth0 -d 10.5.0.10/32 -p tcp -j ACCEPT
COMMIT
"""
    regole, _, _ = parse_iptables(config)
    res = check_f5_servizi_pericolosi(regole, untrusted_ifaces=["eth0"])
    assert len(res) == 1
    assert res[0].code == "F5"
    assert res[0].severity == "alta"
    assert res[0].line_num == 5


