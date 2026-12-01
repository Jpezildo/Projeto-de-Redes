"""Entrada de demonstração do servidor HTTP canônico de ``src``."""

from pathlib import Path
import sys

RAIZ = Path(__file__).resolve().parents[1]
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

from src.server_http import main


if __name__ == "__main__":
    # O wrapper conserva o comando histórico, mas usa a implementação Flask
    # testada. TCP/80 pode exigir privilégios no sistema operacional.
    main(["--host", "0.0.0.0", "--port", "80", *sys.argv[1:]])
