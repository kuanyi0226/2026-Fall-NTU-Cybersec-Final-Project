"""Build the demo front-end twice from the running local lab.

dist-vuln/  ships the service_role key in its JS bundle (scenario S12)
dist-safe/  ships only the anon key (control)

Keys are read from `supabase status` at build time and the output folders
are git-ignored, so no key-shaped string is ever committed.

    python lab/demo-app/build.py && python -m http.server 5173 -d lab/demo-app/dist-vuln
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess  # noqa: S404 - runs the local supabase CLI only
from pathlib import Path

HERE = Path(__file__).parent
LAB = HERE.parent

HTML = """<!doctype html>
<html lang="zh-Hant"><head><meta charset="utf-8"><title>TodoAI - built with an AI app builder</title>
<script type="module" crossorigin src="/assets/{js}"></script>
<style>body{{font:16px system-ui;max-width:560px;margin:40px auto}}li{{margin:6px 0}}</style></head>
<body><h1>TodoAI</h1><p>Your todos (demo app for the RLSentry lab)</p><ul id="list"></ul></body></html>
"""

# Shaped like a minified Vite chunk that bundles supabase-js.
JS = """const Ta=(u,k)=>({from:t=>({select:async()=>{const r=await fetch(`${u}/rest/v1/${t}?select=*`,{headers:{apikey:k,Authorization:`Bearer ${k}`}});return{data:await r.json()}}})});
function createClient(u,k){return Ta(u,k)}
const supabase=createClient("__URL__","__KEY__");
async function load(){const{data:d}=await supabase.from("v13_todos").select();const l=document.getElementById("list");for(const t of d){const li=document.createElement("li");li.textContent=t.title;l.appendChild(li)}}
load();
"""


def status() -> dict:
    out = subprocess.run(["supabase", "status", "-o", "json"], cwd=LAB, capture_output=True,  # noqa: S607
                         text=True, check=True).stdout
    return json.loads(out[out.index("{"):])


def build(name: str, url: str, key: str) -> Path:
    js = JS.replace("__URL__", url).replace("__KEY__", key)
    digest = hashlib.sha256(js.encode()).hexdigest()[:8]
    dist = HERE / f"dist-{name}"
    shutil.rmtree(dist, ignore_errors=True)
    (dist / "assets").mkdir(parents=True)
    (dist / "assets" / f"index-{digest}.js").write_text(js, encoding="utf-8")
    (dist / "index.html").write_text(HTML.format(js=f"index-{digest}.js"), encoding="utf-8")
    return dist


def main() -> None:
    s = status()
    url = s["API_URL"]
    print("built", build("vuln", url, s["SERVICE_ROLE_KEY"]))
    print("built", build("safe", url, s["ANON_KEY"]))


if __name__ == "__main__":
    main()
