# Hosting SBS Command Center

This puts SBS Command Center on its own server at a web address like `https://command.sbsva.com`, so customers, technicians and agents can reach it from anywhere. It takes about 20 minutes.

You need:
- a cloud server running **Ubuntu 24.04** (the smallest plan is enough to start)
- the ability to add a **DNS record** for your domain

## 1. Create the server (Hetzner example)

1. Sign up at https://www.hetzner.com/cloud and open the **Cloud Console**. Create a project, for example "SBS".
2. Click **Add Server** and choose:
   - **Location:** Ashburn, VA (or Hillsboro, OR)
   - **Image:** Ubuntu 24.04
   - **Type:** the smallest shared plan (2 vCPU / 2 GB is plenty to start)
   - **SSH key:** optional. Without one, Hetzner emails you the root password.
   - **Backups:** optional, but recommended. Hetzner backs up the whole server daily for a small extra charge. The installer also keeps its own daily database backups.
3. Click **Create & Buy now**, and copy the server's **IPv4 address**.

## 2. Point your domain at it

Wherever your domain's DNS is managed (GoDaddy, Cloudflare, Network Solutions, Microsoft 365, …), add a record:

| Type | Name | Value | TTL |
|---|---|---|---|
| A | `command` | the server's IPv4 address | 300 (or the lowest allowed) |

That makes `command.sbsva.com` point to the server. It usually takes effect within minutes.

## 3. Run the installer

From Windows, open PowerShell and connect to the server:

```powershell
ssh root@<server IPv4 address>
```

Type `yes` to trust the server, then enter the root password. On the first login you'll be asked to change it.

Then paste, replacing the email with yours. The email is only used for HTTPS certificate notices.

```bash
curl -fsSL https://raw.githubusercontent.com/s1224g/meshgate/main/deploy/install.sh | bash -s -- command.sbsva.com you@sbsva.com
```

It installs and configures everything, then prints:

- the address to open: `https://command.sbsva.com`
- a one-time **setup code**

## 4. First sign-in

Open the address and create your account. Enter the **setup code** from the installer; without it, nobody can create the first account, which becomes the platform admin. Then:

1. Open **Settings** → **Make … the provider**, so your company manages every other organization as a customer.
2. Open **Add device** to connect machines, and **Customers** → **New customer** to add client companies.

Public sign-up is off. Everyone else joins by invitation.

## What the installer sets up

| | |
|---|---|
| **Service** | `systemctl status meshgate`. Restarts automatically, runs as an unprivileged user, and listens on 127.0.0.1 only. |
| **HTTPS** | Caddy, with an automatic Let's Encrypt certificate and HSTS. |
| **Firewall** | ufw: only SSH (22), HTTP (80, for the certificate) and HTTPS (443) are open. |
| **Backups** | Daily at `/var/backups/meshgate`, kept 14 days: the database plus its `secret.key`, which encrypts saved remote-desktop passwords. **Copy these off the server now and then.** |
| **Settings** | `/etc/meshgate.env`. After editing, run `systemctl restart meshgate`. |
| **Logs** | `journalctl -u meshgate -f` |

## Backup storage (for file backup)

Customer backups should go to object storage, not the server's disk. With **Backblaze B2**, for example:

1. Create a **private** bucket, e.g. `sbs-meshgate-backups`.
2. Create an **application key** limited to that bucket, with read and write access.
3. In SBS Command Center, open **Settings → Backup storage (platform)** and enter:
   - **Endpoint:** the bucket's S3 endpoint, e.g. `https://s3.us-east-005.backblazeb2.com`
   - **Region:** the region part, e.g. `us-east-005`
   - **Bucket**, plus the key ID and key
4. Click **Save & test**. It writes, reads and deletes a test file before saving.

Wasabi and Hetzner Object Storage work the same way with their own endpoints.

## Updating

```bash
bash /opt/meshgate/deploy/install.sh
```

This gets the latest version from GitHub and restarts the service. Data, settings and certificates are kept.

## Moving existing machines to the new server

An agent registered with another server (for example, a test server on your laptop) has to join the new one. On that Windows machine, in an **Administrator** PowerShell:

```powershell
node "C:\Program Files\Meshgate\meshgate-agent.js" logout
```

Then follow **Add device → Windows** on the new server.
