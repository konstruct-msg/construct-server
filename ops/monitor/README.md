# The monitor host

A small machine that tells the operator what the main server's alerts say, and notices when the
main server can no longer say anything. It replaces Telegram.

| Part | What it does |
|---|---|
| ntfy | Shows alerts on the phone. Alertmanager on the main server posts to it. |
| Gatus | Asks the main server and the site from outside. Expects a heartbeat from Alertmanager and raises an alert after ten minutes without one. |
| Caddy | TLS. The only public ports: 80 and 443. |

It must not share a machine, a provider or a region with the main server: what takes the server
down would take this down with it. One CPU and 1 GB of memory are enough.

## Setup

1. Rent the machine, install Docker, point a name at it. The name becomes public in the
   certificate logs, so pick one that says nothing.
2. Clone this repository there. `cp ops/monitor/.env.example ops/monitor/.env`, fill in three names.
3. `scripts/monitor-setup.sh`. It prints what to enter in the ntfy app; the password is shown once.
4. In the app: Settings → Default server, then Users, then subscribe to the topic. The default
   server must match the address exactly, or an iPhone is never woken.
5. `scripts/monitor-setup.sh test` — with the phone locked.
6. Copy the four files from `ops/monitor/for-main-server/` to `ops/alertmanager/` on the main
   server, then delete them here.

Status page: `ssh -L 8081:127.0.0.1:8081 <monitor host>`, then http://127.0.0.1:8081.

## Who sees what

| Party | Sees |
|---|---|
| This machine and its provider | The alert's name, severity and summary, for 72 hours. Never an account, a device or a message. |
| ntfy.sh, Apple | That some message arrived, and when: a message id and SHA-256 of the topic's address. Not the text. |
| Anyone else | Nothing, as long as the topic's name stays secret. Whoever knows it can compute the hash and watch *when* we are alerted. |

## The phone is silent

- `docker compose --env-file ops/monitor/.env -f ops/docker-compose.monitor.yml logs ntfy` — a
  `429` from ntfy.sh is its limit on wake-ups; an account there and `upstream-access-token` raise it.
- Open the app. If the message is there, only the wake-up failed: check the default server.
- Nothing watches this machine. Run the test from step 5 once a month.
