"""Point d'entrée ASGI : uvicorn --app-dir src threat_hunting.main:app --host 127.0.0.1 --port 8000"""

from threat_hunting.api.app import create_app

app = create_app()