import subprocess
import pandas as pd
import matplotlib.pyplot as plt

print("Compilando e executando o benchmark em modo release...")
subprocess.run(["cargo", "run", "--release", "--bin", "benchmark"], check=True)

df = pd.read_csv("resultados_benchmark.csv")

# Gráfico 1: Tempo de Geração de Chaves
plt.figure(figsize=(9, 5))
plt.plot(df["bits"], df["tempo_geracao_ms"], marker="o", color="#1f77b4", linewidth=2)
plt.title("Tempo de Geração de Chaves RSA por Tamanho (bits)")
plt.xlabel("Tamanho da Chave n (bits)")
plt.ylabel("Tempo Médio (ms)")
plt.grid(True, linestyle="--", alpha=0.6)
plt.tight_layout()
plt.savefig("grafico_geracao_chaves.png", dpi=300)
plt.close()

# Gráfico 2: Comparação dos Procedimentos de Fatoração (Escala Logarítmica)
df_fatoracao = df.dropna(subset=["tempo_forca_bruta_ms", "tempo_pollard_rho_ms"], how="all")

plt.figure(figsize=(9, 5))
plt.plot(
    df_fatoracao["bits"],
    df_fatoracao["tempo_forca_bruta_ms"],
    marker="s",
    color="#d62728",
    linewidth=2,
    label="Força Bruta",
)
plt.plot(
    df_fatoracao["bits"],
    df_fatoracao["tempo_pollard_rho_ms"],
    marker="^",
    color="#2ca02c",
    linewidth=2,
    label="Pollard-Rho",
)
plt.yscale("log")  # Escala logarítmica evidencia a diferença exponencial
plt.title("Tempo de Fatoração: Força Bruta vs. Pollard-Rho")
plt.xlabel("Tamanho da Chave n (bits)")
plt.ylabel("Tempo Médio (ms) - Escala Logarítmica")
plt.legend()
plt.grid(True, which="both", linestyle="--", alpha=0.6)
plt.tight_layout()
plt.savefig("grafico_fatoracao.png", dpi=300)
plt.close()

print("Gráficos salvos: 'grafico_geracao_chaves.png' e 'grafico_fatoracao.png'")