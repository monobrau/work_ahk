# PatchReport on the River Run lab (webapps LXC)

Same pattern as Callout / TaskMagic: LAN / WireGuard only, systemd system unit, SQLite under `/var/lib`.

## Placement

- Host: `webapps` LXC `10.23.20.110`
- App tree: `/opt/patchreport`
- Data: `/var/lib/patchreport` (SQLite, session secret, `.env`, bootstrap note)
- Bind: `0.0.0.0:8095` (Callout uses `8090`; leave `8080` for VScanMagic-class apps)
- Public URL (via OPNsense Caddy): `https://patchreport.lab.river-run.com`

## Install

On `webapps`, as root, with a release tree ready (tar/scp/git):

```bash
apt-get update
apt-get install -y python3 python3-venv python3-pip
id patchreport || useradd --system --home /opt/patchreport --shell /usr/sbin/nologin patchreport
mkdir -p /opt/patchreport /var/lib/patchreport

# Example: unpack the PatchReport/server tree into /opt/patchreport
# tar -C /opt/patchreport -xzf patchreport-server.tgz
# or: rsync -a PatchReport/server/ webapps:/opt/patchreport/

chown -R patchreport:patchreport /opt/patchreport /var/lib/patchreport
sudo -u patchreport python3 -m venv /opt/patchreport/.venv
sudo -u patchreport /opt/patchreport/.venv/bin/pip install -r /opt/patchreport/requirements.txt

install -m 600 /dev/null /var/lib/patchreport/.env
# Edit /var/lib/patchreport/.env — at minimum set:
#   PATCHREPORT_CHECKIN_TOKEN=<long random write-only token>
# Optional: PATCHREPORT_ADMIN_USER / PATCHREPORT_ADMIN_PASSWORD for first boot.

tr -d '\r' < /opt/patchreport/deploy/linux/patchreport.service > /etc/systemd/system/patchreport.service
systemctl daemon-reload
systemctl enable --now patchreport
```

## First login

```bash
journalctl -u patchreport -n 50 --no-pager
cat /var/lib/patchreport/bootstrap.txt
```

Sign in at `https://patchreport.lab.river-run.com/`, change the admin password, delete `bootstrap.txt`.

## Verify

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8095/api/health
# expect 200

curl -s -o /dev/null -w '%{http_code}\n' \
  -H "Authorization: Bearer $PATCHREPORT_CHECKIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"TEST-PC","status":"clean","product_id":"smoke","mode":"check-only","script_name":"smoke"}' \
  http://127.0.0.1:8095/api/checkin
# expect 200
```

## Caddy (OPNsense) reverse_proxy

Same pattern as the other `*.lab.river-run.com` apps on webapps. Add a site block that forwards to the LXC and preserves client IP / proto:

```caddy
patchreport.lab.river-run.com {
        reverse_proxy 10.23.20.110:8095
}
```

Caddy sets `X-Forwarded-For` and `X-Forwarded-Proto` by default. The unit runs uvicorn with `--proxy-headers --forwarded-allow-ips=*`, and the app records the left-most `X-Forwarded-For` hop as `source_ip` on each check-in.

Do not expose port `8095` outside WireGuard / the reverse proxy.

## Updates

```bash
cd /opt/patchreport
# refresh files (tar/rsync/git)
sudo -u patchreport /opt/patchreport/.venv/bin/pip install -r requirements.txt
systemctl restart patchreport
```

SQLite lives in `/var/lib/patchreport/patchreport.db`. Back that file up with the rest of the lab. The check-in bearer token is write-only: it can insert rows and cannot read the dashboard.
