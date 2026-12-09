import os
import socket
import sqlite3
from scapy.all import ARP, Ether, srp
import pandas as pd
from datetime import datetime
import urllib.request
from fpdf import FPDF

# Mapeamento de portas comuns para auditoria de segurança
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
    8080: "HTTP-Proxy"
}

# Base de conhecimento com as ações corretivas para o usuário tomar
REMEDIATION_GUIDES = {
    21: {
        "titulo": "Porta 21/TCP - Protocolo FTP Exposto",
        "acoes": [
            "- Desative o servico FTP se nao for estritamente necessario (protocolo antigo e sem criptografia).",
            "- Substitua pelo SFTP (SSH File Transfer Protocol) para garantir que as senhas trafeguem criptografadas.",
            "- Bloqueie o acesso anonimo (Anonymous Login) nas configuracoes do servidor FTP."
        ]
    },
    22: {
        "titulo": "Porta 22/TCP - Servico SSH Ativo",
        "acoes": [
            "- Altere a porta padrao 22 para uma porta alta e aleatoria para evitar robos de forca bruta.",
            "- Desabilite a autenticacao por senha e configure obrigatoriamente chaves SSH (Key-based auth).",
            "- Bloqueie o login direto do usuario 'root' no arquivo sshd_config."
        ]
    },
    23: {
        "titulo": "Porta 23/TCP - Protocolo Telnet Ativo (CRITICO)",
        "acoes": [
            "- DESATIVE imediatamente o Telnet. Ele transmite todas as informacoes, incluindo senhas, em texto claro.",
            "- Substitua o Telnet pelo SSH para qualquer gerencia remota de equipamentos."
        ]
    },
    80: {
        "titulo": "Porta 80/TCP - Servidor Web HTTP Sem Criptografia",
        "acoes": [
            "- Instale e configure um certificado SSL/TLS para migrar o servico para HTTPS (Porta 443).",
            "- Force o redirecionamento automatico de HTTP para HTTPS nas configuracoes do servidor (Ex: Nginx/Apache).",
            "- Certifique-se de que a versao do servidor web exibida no banner nao possui CVEs conhecidas."
        ]
    },
    445: {
        "titulo": "Porta 445/TCP - Compartilhamento de Arquivos SMB Detectado",
        "acoes": [
            "- Garanta que este dispositivo NAO esteja expondo a porta 445 diretamente para a Internet no seu roteador.",
            "- Mantenha o Windows Update estritamente atualizado para mitigar exploits conhecidos (como o EternalBlue).",
            "- Se o compartilhamento de arquivos nao for usado nesta maquina, desative o recurso 'Compartilhamento de Arquivos e Impressoras' nas propriedades de rede."
        ]
    },
    3389: {
        "titulo": "Porta 3389/TCP - Area de Trabalho Remota (RDP) Ativa",
        "acoes": [
            "- Nunca exponha o RDP diretamente para a internet publica sem uma camada de VPN.",
            "- Ative a Autenticacao em Nivel de Rede (NLA) nas configuracoes de acesso remoto do Windows.",
            "- Implemente politicas de bloqueio de conta apos tentativas consecutivas de erro para evitar ataques de dicionario."
        ]
    }
}

# --- CONFIGURAÇÃO DO TELEGRAM (OPCIONAL) ---
TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN", "")       # Cole o Token do seu Bot se quiser usar alertas
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")     # Cole o seu Chat ID aqui

DB_PATH = "guardian.db"

def init_db():
    """Inicializa o banco SQLite e a tabela estruturada."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            mac TEXT PRIMARY KEY,
            ip TEXT,
            vendor TEXT,
            open_ports TEXT,
            first_seen TEXT,
            last_seen TEXT
        )
    """)
    conn.commit()
    conn.close()

def send_telegram_alert(ip: str, mac: str, vendor: str, ports: str, is_new: bool):
    """Envia um alerta em tempo real contendo os riscos mapeados para o Telegram."""
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        return
        
    status = "🚨 [NOVO ATIVO DETECTADO]" if is_new else "⚠️ [MUDANÇA DE STATUS]"
    mensagem = (
        f"{status}\n"
        f"IP: {ip}\n"
        f"MAC: {mac}\n"
        f"Fabricante: {vendor}\n"
        f"Portas Abertas: {ports}\n"
        f"Horario: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}"
    )
    
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
        data = urllib.parse.urlencode({"chat_id": TELEGRAM_CHAT_ID, "text": mensagem}).encode("utf-8")
        req = urllib.request.Request(url, data=data)
        urllib.request.urlopen(req, timeout=3)
        print("[🔔] Alerta em tempo real enviado para o Telegram!")
    except Exception as e:
        print(f"[-] Falha ao enviar alerta para o Telegram: {e}")

def upsert_device(ip: str, mac: str, vendor: str, ports: str):
    """Insere ou atualiza os dados históricos do ativo e gerencia a inteligência de alertas."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    cursor.execute("SELECT first_seen, open_ports FROM devices WHERE mac = ?", (mac,))
    row = cursor.fetchone()

    is_new = True
    alertar = False

    if row:
        is_new = False
        antigas_portas = row[1]
        if ports != "Nenhuma detectada" and ports != antigas_portas:
            alertar = True
            
        cursor.execute("""
            UPDATE devices 
            SET ip = ?, vendor = ?, open_ports = ?, last_seen = ? 
            WHERE mac = ?
        """, (ip, vendor, ports, now, mac))
    else:
        if ports != "Nenhuma detectada":
            alertar = True
            
        cursor.execute("""
            INSERT INTO devices (mac, ip, vendor, open_ports, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (mac, ip, vendor, ports, now, now))

    conn.commit()
    conn.close()

    if alertar:
        send_telegram_alert(ip, mac, vendor, ports, is_new)

def get_mac_vendor(mac_address: str) -> str:
    """Consulta o fabricante do hardware na API pública do MAC Vendors."""
    try:
        url = f"https://api.macvendors.com/{mac_address}"
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=2) as response:
            return response.read().decode('utf-8')
    except Exception:
        return "Desconhecido"

def grab_banner(sock: socket.socket, port: int) -> str:
    """Tenta ler os primeiros bytes de resposta (Banner) do serviço TCP aberto."""
    try:
        if port in [80, 8080]:
            sock.sendall(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        
        banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
        
        if "Server:" in banner:
            for line in banner.split("\n"):
                if "Server:" in line:
                    return line.replace("Server:", "").strip()
        
        clean_banner = banner.replace("\r", "").replace("\n", " ")
        return clean_banner[:30] if clean_banner else "Versao Oculta"
    except Exception:
        return "Sem resposta de banner"

def scan_ports(ip_address: str) -> dict:
    """Efetua um scan TCP nas portas mapeadas e extrai suas assinaturas."""
    open_ports_text = []
    ports_found_ids = []
    
    for port, service in COMMON_PORTS.items():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)
        result = sock.connect_ex((ip_address, port))
        
        if result == 0:
            version = grab_banner(sock, port)
            open_ports_text.append(f"{port}/{service} ({version})")
            ports_found_ids.append(port)
            
        sock.close()
        
    return {
        "text": ", ".join(open_ports_text) if open_ports_text else "Nenhuma detectada",
        "ids": ports_found_ids
    }

def scan_network(ip_range: str) -> list:
    """Gerencia a varredura ARP global na rede especificada."""
    init_db()
    print(f"\n[+] Iniciando varredura na rede: {ip_range}")
    
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    result = srp(packet, timeout=3, verbose=0)[0]
    devices = []

    for sent, received in result:
        ip = received.psrc
        mac = received.hwsrc
        
        print(f"[➔] Analisando {ip}... extraindo dados e assinaturas de servicos.")
        vendor = get_mac_vendor(mac)
        port_data = scan_ports(ip)
        
        upsert_device(ip, mac, vendor, port_data["text"])
        
        devices.append({
            "IP": ip,
            "MAC": mac,
            "Fabricante": vendor,
            "Portas_Abertas": port_data["text"],
            "Portas_IDs": port_data["ids"]
        })

    return devices

def get_all_stored_devices() -> list:
    """Lê todos os registros armazenados no histórico do SQLite."""
    conn = sqlite3.connect(DB_PATH)
    df = pd.read_sql_query("SELECT * FROM devices", conn)
    conn.close()
    return df.to_dict(orient="records")

def generate_pdf_report(devices: list):
    """Compila e desenha o relatório analítico final contendo as remediações."""
    os.makedirs("reports", exist_ok=True)
    file_name = f"reports/relatorio_seguranca_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    
    # --- CABEÇALHO ---
    pdf.set_fill_color(26, 36, 43)
    pdf.rect(0, 0, 210, 35, 'F')
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Arial", style="B", size=18)
    pdf.cell(0, 10, "CYBERASSET GUARDIAN - SECURITY REPORT", ln=True, align="C")
    pdf.set_font("Arial", size=10)
    pdf.cell(0, 5, f"Gerado em: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}", ln=True, align="C")
    pdf.ln(15)
    
    # --- SEÇÃO 1: RESUMO ---
    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Arial", style="B", size=14)
    pdf.cell(0, 10, "1. Resumo Executivo", ln=True)
    pdf.set_font("Arial", size=11)
    pdf.multi_cell(190, 6, f"Este documento apresenta o relatorio de auditoria e descoberta de ativos realizado na rede interna. "
                           f"Foram identificados um total de {len(devices)} dispositivo(s) ativo(s). O mapeamento abaixo "
                           f"inclui as assinaturas e as portas coletadas ativamente.")
    pdf.ln(5)
    
    # --- SEÇÃO 2: INVENTÁRIO ---
    pdf.set_font("Arial", style="B", size=14)
    pdf.cell(0, 10, "2. Inventario de Ativos e Diagnostico de Portas", ln=True)
    pdf.ln(2)
    
    # Cabeçalho da Tabela
    pdf.set_font("Arial", style="B", size=9)
    pdf.set_fill_color(41, 128, 185)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(25, 8, "Endereco IP", border=1, fill=True, align="C")
    pdf.cell(35, 8, "MAC Address", border=1, fill=True, align="C")
    pdf.cell(35, 8, "Fabricante", border=1, fill=True, align="C")
    pdf.cell(95, 8, "Portas TCP e Versoes (Banner)", border=1, fill=True, align="C")
    pdf.ln()
    
    # Linhas da Tabela
    pdf.set_font("Arial", size=8)
    pdf.set_text_color(0, 0, 0)
    
    todas_as_portas_abertas = set()
    
    for dev in devices:
        if "Nenhuma" not in dev['Portas_Abertas']:
            pdf.set_fill_color(253, 237, 237)
            fill_line = True
            for pid in dev['Portas_IDs']:
                todas_as_portas_abertas.add(pid)
        else:
            fill_line = False
            
        pdf.cell(25, 8, dev['IP'], border=1, fill=fill_line, align="C")
        pdf.cell(35, 8, dev['MAC'], border=1, fill=fill_line, align="C")
        pdf.cell(35, 8, dev['Fabricante'][:18], border=1, fill=fill_line, align="C")
        pdf.cell(95, 8, dev['Portas_Abertas'][:65], border=1, fill=fill_line, align="C")
        pdf.ln()
        
    pdf.ln(10)
    
    # --- SEÇÃO 3: PLANO DE AÇÃO (REMEDIAÇÃO) ---
    pdf.set_font("Arial", style="B", size=14)
    pdf.cell(0, 10, "3. Plano de Acao e Remediacao Recomendado", ln=True)
    pdf.ln(2)
    
    if todas_as_portas_abertas:
        pdf.set_font("Arial", size=10)
        pdf.multi_cell(190, 5, "Para mitigar os riscos associados aos servicos expostos detectados na tabela acima, execute as seguintes acoes preventivas:")
        pdf.ln(4)
        
        for port_id in todas_as_portas_abertas:
            if port_id in REMEDIATION_GUIDES:
                guide = REMEDIATION_GUIDES[port_id]
                
                pdf.set_font("Arial", style="B", size=11)
                pdf.set_text_color(192, 57, 43)
                pdf.cell(0, 6, f"-> {guide['titulo']}", ln=True)
                
                pdf.set_text_color(0, 0, 0)
                pdf.set_font("Arial", size=10)
                for acao in guide['acoes']:
                    pdf.multi_cell(190, 5, f"   {acao}")
                pdf.ln(4)
    else:
        pdf.set_fill_color(46, 204, 113)
        pdf.rect(10, pdf.get_y() + 2, 190, 15, 'F')
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Arial", style="B", size=11)
        pdf.ln(5)
        pdf.cell(0, 5, "   [RECOMENDACAO]: Nenhuma acao corretiva pendente. Todos os ativos estao protegidos.", ln=True)
        
    pdf.output(file_name)
    print(f"\n[📄] Relatório com plano de ação em PDF gerado em: {file_name}")
