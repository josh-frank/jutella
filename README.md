# jutella

A minimal end-to-end encrypted terminal chat using MLS, in TypeScript on Deno.

**Experimental and not audited.** Don't use it for anything sensitive.

| File | What it does |
|---|---|
| `jutella.ts` | CLI client |
| `crypto.ts` | All MLS code (`ts-mls`) |
| `relay.ts` | Forwards messages between clients, stores nothing |
| `deno.json` | Pins dependencies |
| `test.ts` | Tests |
| `jutella.service` | systemd unit for the relay |

## Test locally

Install [Deno](https://deno.com) 2 (tested with 2.9.10). The first client run downloads the dependencies.

Open three terminals in this folder:

    # 1: relay
    deno run --allow-net relay.ts

    # 2: room creator (start before anyone joins)
    deno run --allow-net jutella.ts --name ana --room den --create

    # 3: joiner (use the --creator value printed by terminal 2)
    deno run --allow-net jutella.ts --name bo --room den --creator FINGERPRINT

Then check:

1. Ana sees Bo's fingerprint. Compare it with the one in Bo's terminal, then type `/invite 0` as Ana.
2. Bo compares Ana's fingerprint with the one in Ana's terminal.
3. Send messages both ways.
4. Start a third client named `cy` (with the same `--creator`) and invite it with `/invite 1`.
5. As Ana, type `/remove` followed by Bo's fingerprint without spaces. Send another message: Cy should read it and Bo should not.

Run the tests with `deno test --allow-net --allow-run test.ts` (port 8765 must be free).

Type-check with `deno check jutella.ts relay.ts crypto.ts`. Ctrl+D quits a client.

## Deploy the relay

You need an Ubuntu or Debian server and a domain pointing to it. Replace `chat.example.com` below. Run these from this folder:

    sudo apt install nginx certbot python3-certbot-nginx curl unzip
    curl -fsSL https://deno.land/install.sh | sudo DENO_INSTALL=/usr/local sh
    sudo mkdir -p /opt/jutella
    sudo cp relay.ts /opt/jutella/
    sudo cp jutella.service /etc/systemd/system/
    sudo systemctl daemon-reload
    sudo systemctl enable --now jutella

Create `/etc/nginx/conf.d/jutella.conf`:

    server {
        listen 80;
        server_name chat.example.com;

        location = /ws {
            proxy_pass http://127.0.0.1:8765;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_read_timeout 1h;
        }
    }

Add TLS and reload:

    sudo certbot --nginx -d chat.example.com
    sudo nginx -t && sudo systemctl reload nginx

If the first web app is still configured for this domain, remove its nginx config and stop its `chat` service, which uses the same port.

## Connect

Each person needs Deno and this folder on their own computer:

    deno run --allow-net jutella.ts --name ana --room den --create --relay wss://chat.example.com/ws
    deno run --allow-net jutella.ts --name bo --room den --creator FINGERPRINT --relay wss://chat.example.com/ws

Ana sends her fingerprint to joiners over a channel you trust, not through this chat.

## Troubleshooting

- **Relay won't start:** `journalctl -u jutella -n 50`. Check that nothing else is using port 8765.
- **Joiner waits forever:** the creator must already be connected. Restart the joiner.
- **Disconnected after a quiet hour:** that's the nginx timeout. There is no reconnect yet.

## Limits

- Keys live in memory. Quitting means a new identity and a new invite. If the creator quits, everyone should restart.
- Only the creator can invite or remove. Invites carry the creator's signature.
- The relay allows 500 connections, 32 per room. Someone can still fill a room and lock others out.
- The 4-character tag next to a name is a visual hint, not proof of identity.
- No history, offline delivery or reconnect.
- Messages still in flight when someone is invited or removed are dropped.
- Keys refresh about every 10 minutes (`--refresh SECONDS`, at least 60, 0 turns it off). Members propose, the creator commits.
- While a member's update waits for the creator's commit, nobody who has seen it can send. If the creator is gone, restart.
- Anyone can connect to the relay and send join requests, so check every fingerprint.
- The relay can see room names, names in join requests, IP addresses, timing and message sizes.
- Only the `ts-mls` backend exists. OpenMLS still needs a wrapper.
## To-do

| Feature | What it takes here |
|---|---|
| Encrypted sqlite db ||
| member self-updating ||
| Persistent identity | Small: store the signature key |
| Changed-key warnings and "verified" contacts | Small: a contacts table |
| Forward secrecy | Mostly there, but old keys must really be deleted from disk |
| Key refreshing | Medium: periodic commits |
| Offline delivery | Large: the relay needs an ordered queue |
| Disappearing messages | Small, but it can't force others to delete |
| Multiple devices | Large: each device is its own group member |
