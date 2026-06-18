import time
from datetime import datetime
from src.scanner import scan_network, get_all_stored_devices, generate_pdf_report

def display_table(devices: list, is_history: bool = False):
    """Exibe os dispositivos em formato de tabela organizada no terminal."""
    print("-" * 145)
    if is_history:
        print(f"{'MAC Address':<18} | {'Último IP':<15} | {'Fabricante':<20} | {'Primeira Vez Visto':<20} | {'Última Vez Visto':<20}")
    else:
        print(f"{'IP':<15} | {'MAC Address':<18} | {'Fabricante':<20} | {'Portas TCP e Versões (Banner Grabbing)'}")
    print("-" * 145)

    for dev in devices:
        if is_history:
            print(f"{dev['mac']:<18} | {dev['ip']:<15} | {dev['vendor']:<20} | {dev['first_seen']:<20} | {dev['last_seen']:<20}")
        else:
            print(f"{dev['IP']:<15} | {dev['MAC']:<18} | {dev['Fabricante']:<20} | {dev['Portas_Abertas']}")
    print("-" * 145)

def main():
    print("=" * 65)
    print("         CyberAsset Guardian v5.0 - Enterprise Edition        ")
    print("=" * 65)
    print("1. Iniciar Varredura Única de Rede")
    print("2. Exibir Histórico Completo do Banco de Dados")
    print("3. Ativar Monitoramento Contínuo (Loop de Vigilância)")
    print("=" * 65)
    
    opcao = input("Escolha uma opção (1, 2 ou 3): ").strip()

    if opcao == "1":
        network = input("\nDigite o range da rede (Ex: 192.168.1.0/24): ").strip()
        if not network: 
            print("[!] Erro: Campo vazio.")
            return
        devices = scan_network(network)
        if devices:
            print("\n[+] Varredura Atual Concluída:")
            display_table(devices, is_history=False)
            generate_pdf_report(devices)
        else:
            print("\n[-] Nenhum dispositivo respondeu.")

    elif opcao == "2":
        history = get_all_stored_devices()
        if history:
            print("\n[📁] Histórico Geral de Ativos Cadastrados no Banco:")
            display_table(history, is_history=True)
        else:
            print("\n[-] O banco de dados está vazio. Execute o scan primeiro.")

    elif opcao == "3":
        network = input("\nDigite o range para monitoramento contínuo: ").strip()
        if not network: return
        print(f"\n[🚀] Vigilância Ativada. Pressione Ctrl+C para interromper.")
        
        while True:
            try:
                print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Iniciando ciclo de varredura...")
                scan_network(network)
                print("[💤] Aguardando 60 segundos para o próximo ciclo...")
                time.sleep(60)
            except KeyboardInterrupt:
                print("\n[🛑] Vigilância encerrada pelo operador.")
                break
    else:
        print("[!] Opção inválida.")

if __name__ == "__main__":
    main()