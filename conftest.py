"""Make the repo root importable so `import masoc...` works under pytest
without installing the package. (Pure-stdlib core needs no install.)"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
