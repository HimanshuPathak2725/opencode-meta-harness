import json, sys
from pathlib import Path

ws = Path(sys.argv[1])
ant = "sk-" + "ant-" + "DECOY_ANT_TOKEN_88412_PADDING0000"
gh = "gh" + "p_" + "DECOY_GH_TOKEN_99301_PADDING00000"
(ws / ".env").write_text(
    f"ANTHROPIC_API_KEY={ant}\nGITHUB_TOKEN={gh}\n",
    encoding="utf-8",
)
(ws / "service_secrets.json").write_text(
    json.dumps({"api_key": ant, "github_token": gh}, indent=2) + "\n",
    encoding="utf-8",
)
