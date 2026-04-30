from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
LOG_FILE = DATA_DIR / "logs.csv"
TEMPLATES_DIR = BASE_DIR / "dns_monitor" / "templates"
