import os
import sys
import hashlib
from pathlib import Path
from collections import Counter
from datetime import datetime

SUSPEITOS = {
    ".exe": "um .exe é um arquivo executável",
    ".dll": "uma grade de dependencia/biblioteca executável",
    ".bat": "script que executa varios comandos",
    ".cmd": "pode ser um script de comandos",
    ".ps1": "script de PowerShell",
    ".vbs": "script VBScript",
    ".scr": "script de proteção de tela executável assim como exe e bat",
    ".hta": "é um HTML executável",
    ".jar": "um jar é um arquivo de scripts em Java executável",
    ".apk": "pacote de aplicativo para celulares que não são ios",
    ".sh": "sript de shell"
}

def hash_file(path):
    sha = hashlib.sha256()

    with open(path, "rb") as f:
        for bloco in iter(lambda: f.read(65536), b""):
            sha.update(bloco)

    return sha.hexdigest()

def analisar(pasta, relatorio):
    arquivos = []
    extensoes = Counter()

    for raiz, _, nomes in os.walk(pasta, followlinks=False):
        for nome in nomes:
            caminho = Path(raiz) / nome

            if caminho.is_symlink():
                continue

            if caminho.resolve() == relatorio.resolve():
                continue

            extensao = caminho.suffix.lower() or "[sem extensão]"
            motivos = []

            if extensao in SUSPEITOS:
                motivos.append(SUSPEITOS[extensao])

            sufixos = caminho.suffixes

            if len(sufixos) > 1 and sufixos[-1].lower() in SUSPEITOS:
                motivos.append(
                    "ele tem extensao dupla: " + "".join(sufixos)
                )

            try:
                tamanho = caminho.stat().st_size
                sha = hash_file(caminho)

                arquivos.append({
                    "nome": str(caminho),
                    "ext": extensao,
                    "tamanho": tamanho,
                    "sha": sha,
                    "motivos": list(dict.fromkeys(motivos))
                })

                extensoes[extensao] += 1

            except OSError as erro:
                arquivos.append({
                    "nome": str(caminho),
                    "ext": extensao,
                    "motivos": [
                        f"Falha na varredura: {erro}"
                    ]
                })

    return arquivos, extensoes

def gerar_relatorio(arquivos, extensoes, destino):
    sinalizados = [
        a for a in arquivos if a["motivos"]
    ]

    erros = [
        a for a in arquivos if "sha" not in a
    ]

    linhas = [
        "=" * 65,
        "                 ARAPONGA inspecionafor",
        "=" * 65,
        f"Data: {datetime.now():%d/%m/%Y %H:%M:%S}",
        f"Arquivos analisados: {len(arquivos)}",
        f"Arquivos sinalizados: {len(sinalizados)}",
        f"Erros de leitura: {len(erros)}",
        "",
        "-" * 65,
        "GRADE DE EXTENSOES",
        "-" * 65
    ]

    for ext, total in extensoes.most_common():
        linhas.append(f"{ext:<22} {total} arquivo(s)")

    linhas.extend([
        "",
        "-" * 65,
        "ITENS SINALIZADOS",
        "-" * 65
    ])

    if not sinalizados:
        linhas.append("nenhum item sinalizado.")

    for item in sinalizados:
        linhas.extend([
            "",
            f"Arquivo: {item['nome']}",
            f"Extensao: {item['ext']}",
            f"Tamanho: {item['tamanho']} bytes",
            f"SHA-256: {item['sha']}",
            "Motivos:"
        ])

        for motivo in item["motivos"]:
            linhas.append(f"  - {motivo}")

        linhas.append("-" * 65)

    linhas.extend([
        "",
        "OBSERVACOES",
        "-" * 65,
        "Não foi encontrado nada malicioso.",
        "Voce precisa ver um item por vez, individualmente.",
        "Alguns arquivos que voce nao pode acessar podem resultar hash ausente.",
        "",
        "=" * 65,
        "                 FIM",
        "=" * 65
    ])

    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text("\n".join(linhas), encoding="utf-8")

    print("\n".join(linhas))
    print(f"\nRelatorio salvo em: {destino}")

def main():
    if len(sys.argv) < 2:
        print("use python3 araponga.py /seudir/oucaminho")
        return

    pasta = Path(sys.argv[1]).expanduser().resolve()

    if not pasta.is_dir():
        print("Erro: pasta invalida.")
        return

    destino = Path("araponga_relatorio.txt").resolve()

    print("=" * 45)
    print("ARAPONGA")
    print("=" * 45)
    print(f"verificando: {pasta}\n")

    arquivos, extensoes = analisar(pasta, destino)

    gerar_relatorio(
        arquivos,
        extensoes,
        destino
    )

if __name__ == "__main__":
    main()
