"""Container entrypoint. Binding every interface is how a container serves
traffic; the network boundary is the orchestrator's, not this process's."""
from waitress import serve

from app.views import app

if __name__ == "__main__":
    serve(app, host="0.0.0.0", port=8080)
