#!/usr/bin/env python3
"""Write the public page's data file. Usage: public_export.py APP_DIR OUT.json"""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import data
Path(sys.argv[2]).write_text(json.dumps(data.public_payload(sys.argv[1]), ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
