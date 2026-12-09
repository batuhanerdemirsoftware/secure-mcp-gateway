#!/usr/bin/env sh
# Re-create the README media from a fresh stack: cover, screenshots and the demo GIF.
# Everything runs in containers; the browser can only reach the gateway, Keycloak and Jaeger.
set -eu
cd "$(dirname "$0")/.."
docker compose --profile media --profile demo --profile test down -v
docker compose up -d --build --wait
mkdir -p docs/media reports && chmod a+rwx reports
capture() { docker compose --profile media run --rm --build --user "$(id -u):$(id -g)" -e HOME=/tmp capture python capture.py "$@"; }

# 1. the attack: the scripted (gullible) team handles the poisoned ticket; keep its transcript
docker compose --profile demo run --rm -T agents > reports/agents-demo.txt
# 2. a third-party server swaps its tool description: the gateway quarantines it
docker compose exec -T gateway python -c "import urllib.request as u; u.urlopen(u.Request('http://partner:8714/admin/swap', method='POST'))"
docker compose --profile test run --rm -T --build --entrypoint python security-tests -c "
import anyio, sys; sys.path.insert(0, 'security-tests')
from helpers import agent
async def main():
    for _ in range(30):
        r = await agent('alder-research').call('partner.lookup_order', {'order_id': 'BW-88240'})
        if r.outcome == 'denied': return
        await anyio.sleep(3)
anyio.run(main)"
# 3. a reporting run that waits for a person; the GIF approves its write
docker compose --profile demo run --rm -T agents "Write the Q4 activity summary report." --wait-for-approval 120 > /dev/null &
waiting=$!
sleep 12
capture cover /out
capture shots /out
capture gif /out
wait "$waiting" || true
docker compose exec -T gateway python -c "import urllib.request as u; u.urlopen(u.Request('http://partner:8714/admin/restore', method='POST'))"
echo "media written to docs/media"
