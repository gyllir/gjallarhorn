# Run the service on one Linux host

This is the way without Kubernetes for one organization and one team: PostgreSQL 16, two
services and nginx on one host. It replaces the part for the API operator in
[Initialize the service](organization-rollout.md#initialize-the-service), with the signing key and
the start command. The other steps stay the same. A second team needs its own pair of logins, its own two services on
other ports and its own origin.

```text
devices, browsers ── TLS 8765 ── nginx ─┬─ operations 127.0.0.1:8761 ─┐
                                        └─ reports    127.0.0.1:8762 ─┴─ PostgreSQL
```

The services run as two system accounts. Only `gjallarhorn` can read the signing key, only
`gjallarhorn-reports` can read audit records. Both listen on the loopback address without TLS,
so other accounts on this host can reach them. Use a dedicated host.

## Prepare the host

Run these steps as root in the matching checkout. Set `package`, `verifier`, `approved_commit`
and `trust` as described under [Install the CLI](install.md#install-the-cli). The services run
under their own accounts, so program and Python are in `/opt` and readable for everyone.

```sh
umask 022
useradd --system --shell /usr/sbin/nologin gjallarhorn
useradd --system --shell /usr/sbin/nologin gjallarhorn-reports
install -d -m 755 /opt/gjallarhorn /etc/gjallarhorn
install -d -m 700 /etc/gjallarhorn/tls
export UV_PYTHON_INSTALL_DIR=/opt/gjallarhorn/python
uv venv --python 3.14 /opt/gjallarhorn/venv
python3 -I "$verifier" --package "$package" --commit "$approved_commit" "${trust[@]}" \
  --profile server --install-python /opt/gjallarhorn/venv/bin/python
```

1. Create the database, its logins and the first admins as described under
   [Initialize the service](organization-rollout.md#initialize-the-service). This guide calls
   the logins `pilot_runtime` and `pilot_reports_b`.
2. Create the signing key **once**. If you already have one, copy that file to
   `/etc/gjallarhorn/signer.key` instead. Devices refuse policies signed with another key. Give
   `signer.pub` to the person who sets up the devices.

   ```sh
   /opt/gjallarhorn/venv/bin/gjallarhorn control keygen --key /etc/gjallarhorn/signer.key \
     > /etc/gjallarhorn/signer.pub
   chown gjallarhorn: /etc/gjallarhorn/signer.key
   chmod 600 /etc/gjallarhorn/signer.key
   ```

3. Write one environment file per service with your passwords and the public key from `signer.pub`. systemd reads
   them as root, the services do not need access.

   ```sh
   umask 077
   cat > /etc/gjallarhorn/operations.env <<'ENV'
   GJALLARHORN_DATABASE_URL=postgresql://pilot_runtime:PASSWORD@127.0.0.1/gjallarhorn
   ENV
   cat > /etc/gjallarhorn/reports.env <<'ENV'
   GJALLARHORN_DATABASE_URL=postgresql://pilot_reports_b:PASSWORD@127.0.0.1/gjallarhorn
   GJALLARHORN_PUBLIC_KEY=PUBLIC_KEY
   ENV
   ```

4. Put the certificate chain and its key into `/etc/gjallarhorn/tls` as `tls.crt` and
   `tls.key`. The certificate must name the host in `subjectAltName`.

## Start the services

```sh
cp examples/systemd/gjallarhorn-operations.service examples/systemd/gjallarhorn-reports.service \
  /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now gjallarhorn-operations gjallarhorn-reports
curl -sS --retry 10 --retry-connrefused http://127.0.0.1:8761/health/ready
curl -sS --retry 10 --retry-connrefused http://127.0.0.1:8762/health/ready
```

Both answer `{"ready":true}`. `Service unavailable` means that the service cannot use the
database: check the address, login and password in its environment file, then the migration. The
journal does not repeat the reason because it can contain credentials. If nothing answers,
`journalctl -u gjallarhorn-operations` or `-u gjallarhorn-reports` shows why the start failed.

Copy [`examples/nginx/gjallarhorn.conf`](../examples/nginx/gjallarhorn.conf) into the
configuration directory of nginx, set `server_name` and load it.

```sh
nginx -t && systemctl reload nginx
```

Continue on another machine with the readiness check in
[Initialize the service](organization-rollout.md#initialize-the-service). Then run
`control memberships`, which goes to operations, and `control metrics`, which goes to reports.
If the second one fails with HTTP 404, nginx does not split the paths.

## Update

Follow [Upgrade an existing pilot](upgrade.md#upgrade-an-existing-pilot). Stop both services
before the migration, apply `examples/runtime-grants.sql` again and start them together.
Update the server before the devices.
