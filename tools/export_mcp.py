"""Write canonical tool definitions including authorization scopes to stdout."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from nyx4r4.mcp import TOOLS
from nyx4r4.mcp_policy import manifest

if __name__ == "__main__":
    sys.stdout.buffer.write(manifest(TOOLS))
