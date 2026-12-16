#!/bin/bash
# Builds a throwaway mapper folder for the terminal end-to-end tests: a copy of the runtime files,
# a generated fixture snapshot whose first switch is renamed to "sw1" at <device ip> (where the test
# sshd listens), and a Configuration.json whose Allowed Scopes cover it. Test-only.
#   prepare-app.sh <app dir> <device ip> [scope prefix]
set -euo pipefail
app="$1"; ip="$2"; scope="${3:-127.0.0.}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
rm -rf "$app"; mkdir -p "$app/Network_Maps"
cp "$root/Start-NetworkMapper.ps1" "$app/"
cp -r "$root/lib" "$app/lib"
fx="$app/fixture"
node "$root/web-src/tools/generate-fixture.mjs" --out "$fx" --devices 24 --snapshots 1 --now >/dev/null 2>&1
src="$(ls "$fx"/NetworkMap_*.fixture.json | head -1)"
stamp="$(basename "$src" | sed -E 's/^NetworkMap_([0-9_-]+)\.fixture\.json$/\1/')"
node -e '
const fs = require("fs");
const [src, dst, ip] = process.argv.slice(1);
const j = JSON.parse(fs.readFileSync(src, "utf8"));
const d = j.Topology[0];
const old = d.DeviceIP;
let text = JSON.stringify(j).split(JSON.stringify(old)).join(JSON.stringify(ip));
const k = JSON.parse(text);
k.Topology[0].Hostname = "sw1";
fs.writeFileSync(dst, JSON.stringify(k));
' "$src" "$app/Network_Maps/NetworkMap_${stamp}.json" "$ip"
printf '{"devices":[],"credentials":{"username":"psnmtest","password":""},"settings":{"allowedScopes":["%s","10."]}}\n' "$scope" > "$app/Configuration.json"
rm -rf "$fx"
echo "$app"
