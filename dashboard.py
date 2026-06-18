import streamlit as st
import sqlite3
import pandas as pd

st.set_page_config(page_title="CyberAsset Guardian Dashboard", layout="wide")

st.title("🛡️ CyberAsset Guardian - Painel de Controle de Ativos")
st.subheader("Análise estatística e gerencial histórica da rede local")

# Estabelece conexão com o banco de dados local
conn = sqlite3.connect("guardian.db")

try:
    df = pd.read_sql_query("SELECT * FROM devices", conn)
    conn.close()

    if not df.empty:
        # --- CARDS DE MÉTRICAS MÁXIMAS ---
        total_ativos = len(df)
        com_risco = len(df[df['open_ports'] != "Nenhuma detectada"])
        
        col1, col2 = st.columns(2)
        col1.metric("Total de Ativos Mapeados", total_ativos)
        col2.metric("Dispositivos com Portas Expostas", com_risco, delta_color="inverse")
        
        st.write("---")
        
        # --- GRÁFICOS VISUAIS ---
        st.subheader("📊 Distribuição de Dispositivos por Fabricante")
        vendor_counts = df['vendor'].value_counts()
        st.bar_chart(vendor_counts)
        
        st.write("---")
        
        # --- TABELA DE DADOS DINÂMICA ---
        st.subheader("🗄️ Histórico Completo de Dispositivos Armazenados")
        df_display = df.rename(columns={
            "mac": "MAC Address",
            "ip": "Último IP Conhecido",
            "vendor": "Fabricante do Hardware",
            "open_ports": "Portas TCP / Serviços",
            "first_seen": "Primeira Vez Identificado",
            "last_seen": "Última Varredura Registrada"
        })
        # AJUSTADO: Utiliza a nova sintaxe 'width="stretch"' recomendada pelo Streamlit
        st.dataframe(df_display, width="stretch")
        
    else:
        st.warning("O banco de dados está vazio. Execute uma varredura de rede primeiro no terminal do arquivo main.py.")
except Exception:
    st.error("Arquivo de banco de dados 'guardian.db' não encontrado. Execute o arquivo main.py pelo menos uma vez para iniciar.")