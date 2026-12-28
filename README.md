# `jutella`

A small end-to-end encrypted chat. Needs Python 3.9+, nginx and a domain (browser crypto requires HTTPS).

## Deploy (Ubuntu/Debian)
Replace `chat.example.com` in `chat.service` and `nginx.conf`, then from this folder:

    sudo apt install nginx python3-venv certbot python3-certbot-nginx
    sudo cp -r . /opt/jutella
    sudo python3 -m venv /opt/jutella/venv
    sudo /opt/jutella/venv/bin/pip install "websockets>=13"
    sudo cp chat.service /etc/systemd/system/
    sudo systemctl enable --now chat
    sudo cp nginx.conf /etc/nginx/conf.d/chat.conf
    sudo certbot --nginx -d chat.example.com
    sudo systemctl reload nginx

## Security limits
- Whoever controls the server can serve altered JavaScript and steal passphrases.
- Use a generated passphrase and share it over another secure channel.
- Anyone with the passphrase can read history and post under any name.
- No forward secrecy: a leaked passphrase exposes recorded messages.
- The server sees IPs, timing and message sizes, and can drop or replay messages.
- Not audited. History is in memory and clears on restart.
