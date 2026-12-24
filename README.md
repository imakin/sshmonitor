# SSH Monitor

Records every SSH attempt from journald into SQLite and shows it on a single web page.
One SSH connection = one row. No npm dependencies; it only needs Node 22.13 or newer.

- `server.js`: reads `journalctl`, writes to `data/ssh.db`, serves the page
- `parse.js`: turns sshd log lines into data (tests: `npm test`)
- `index.html`: the page with the tables and charts

## Install on the server

1. Copy this folder to the server, then check the Node version with `node -v`.

2. Allow the user that runs PM2 to read the logs (not needed if PM2 runs as root):

   ```bash
   sudo usermod -aG systemd-journal $USER
   ```

   Log out and back in. The PM2 daemon must also be restarted to pick up the new permission.
   **This briefly restarts all PM2 apps:**

   ```bash
   pm2 save && pm2 update
   ```

   If PM2 is started by systemd (`pm2 startup`), use `sudo systemctl restart pm2-$USER` instead.

3. Start it:

   ```bash
   pm2 start server.js --name sshmonitor && pm2 save
   ```

4. Create a password hash (use a long password, because login attempts are not rate limited):

   ```bash
   caddy hash-password
   ```

5. Copy the contents of `Caddyfile.example` into `/etc/caddy/Caddyfile`, replace the domain, path and hash, then:

   ```bash
   sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
   ```

Optional environment variables: `PORT` (3022), `KEEP_DAYS` (90), `DATA_DIR` (`./data`).

## Change the SSH port without locking yourself out

Keep your current SSH session open until the new port is proven to work.

1. In `/etc/ssh/sshd_config`, enable both ports first:

   ```
   Port 22
   Port 2222
   ```

2. Open the new port in the server firewall (for example `sudo ufw allow 2222/tcp`) and in your VPS provider's firewall.

3. Check the config, then apply it:

   ```bash
   sudo sshd -t && sudo systemctl daemon-reload && sudo systemctl restart ssh
   ```

   On Ubuntu with socket activation (`systemctl is-active ssh.socket` prints `active`),
   restart `ssh.socket` instead of `ssh`. On RHEL the service is named `sshd`, and SELinux needs
   `sudo semanage port -a -t ssh_port_t -p tcp 2222`.

4. From a new terminal, try `ssh -p 2222 user@server`. Also move every automated client
   (the `tunnel` user, deploys, backups, git) to the new port.

5. Once everything has moved, remove the `Port 22` line, repeat step 3, and close port 22 in the firewall.

After port 22 is closed, attacks on it no longer reach sshd, so they are no longer recorded here.
Changing the port only reduces noise. The real protection is still key-only login:

```
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
```
