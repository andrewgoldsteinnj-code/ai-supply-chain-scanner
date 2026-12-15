"""Build a small sample project with known problems. All names and values are fictional samples.
The pickle is a harmless-looking stub that would run `echo` if loaded. The scanner never loads it."""
import json
import os
import zipfile

BAD_PICKLE = b"cos\nsystem\n(S'echo SAMPLE-NOT-RUN'\ntR."
STACK_PICKLE = b"\x80\x04\x8c\nsubprocess\x94\x8c\x03run\x94\x93\x8c\x04echo\x94\x85\x94R."


def make_demo(root):
    def w(rel, data, mode="w"):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, mode) as f:
            f.write(data)

    w("models/classifier.pkl", BAD_PICKLE, "wb")
    w("models/stack.pickle", STACK_PICKLE, "wb")
    with zipfile.ZipFile(os.path.join(root, "models.pt"), "w") as z:
        z.writestr("archive/data.pkl", BAD_PICKLE)
    w("app/load.py", "import torch, pickle\nfrom transformers import AutoModel\n"
      "m = torch.load('w.pt')\nx = AutoModel.from_pretrained('sample-org/sample-model', trust_remote_code=True)\n"
      "y = pickle.load(open('d.bin', 'rb'))\nok = torch.load('w.pt', weights_only=True)\n"
      "z = AutoModel.from_pretrained('./local', trust_remote_code=False)\n")
    w(".mcp.json", json.dumps({"mcpServers": {
        "notes": {"command": "npx", "args": ["-y", "sample-notes-mcp@latest"]},
        "tickets": {"command": "uvx", "args": ["sample-tickets-mcp==1.2.3"], "env": {"API_TOKEN": "sample-0123456789abcdef"}},
        "pinned": {"command": "npx", "args": ["-y", "sample-pinned-mcp@2.0.1"], "env": {"API_TOKEN": "${SAMPLE_TOKEN}"}},
        "remote": {"url": "http://mcp.sample.example/v1"}}}, indent=1))
    w("requirements.txt", "torch\ntransformers>=4.0\nopenai==1.2.3\nrequests\n")
