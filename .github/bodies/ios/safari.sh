#!/bin/bash
# Loads each page in Safari on an iPhone simulator, at the standard text
# size and at the largest accessibility size, and takes screenshots: the
# top, and where the first overlapping text is. Branch eas-mime-repair-ci only.
set -euo pipefail
pages=$1 shots=$2
mkdir -p "$shots"
python3 "$(dirname "$0")/serve.py" "$pages" & server=$!
trap 'kill $server' EXIT
device=$(xcrun simctl list devices available -j | python3 -c 'import json,sys
d=json.load(sys.stdin)["devices"]
c=[x for k,v in d.items() if "iOS" in k for x in v if x["name"].startswith("iPhone 16") and "Plus" not in x["name"] and "Pro" not in x["name"]]
c=c or [x for k,v in d.items() if "iOS" in k for x in v if x["name"].startswith("iPhone")]
print(c[-1]["udid"])')
xcrun simctl boot "$device"
xcrun simctl bootstatus "$device" -b
xcrun simctl list devices | grep "$device" | tee "$shots/device.txt"
sleep 20
for size in large accessibility-extra-extra-extra-large; do
  xcrun simctl ui "$device" content_size "$size"
  for page in "$pages"/*.html; do
    name=$(basename "$page" .html)
    : > "$pages/reports.jsonl"
    xcrun simctl openurl "$device" "http://127.0.0.1:8123/$name.html?t=$size"
    sleep 8
    xcrun simctl io "$device" screenshot "$shots/$size-$name-top.png"
    report=$(tail -1 "$pages/reports.jsonl" || true)
    echo "$size $report" | tee -a "$shots/reports.txt"
    first=$(python3 -c 'import json,sys; r=json.loads(sys.argv[1] or "{}"); print(max(0,(r.get("firstOverlap") or 0)-150) if r.get("firstOverlap") is not None else "")' "$report" 2>/dev/null || true)
    if [ -n "$first" ]; then
      xcrun simctl openurl "$device" "http://127.0.0.1:8123/$name.html?y=$first"
      sleep 6
      xcrun simctl io "$device" screenshot "$shots/$size-$name-overlap.png"
    fi
  done
done
