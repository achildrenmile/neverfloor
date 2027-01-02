# A server on the internet

This is for a rented machine that holds nothing else. Never open a Neverfloor that stands in your own network to the internet.

On the internet, a scan means nothing: every address is scanned all day. What counts there is level 3 and 4.

## What you need

- A fresh Ubuntu 24.04 with a public IPv4, reachable by SSH key. 1 GB of memory is enough.
- The ports 443, 6443 and 4000 open in the firewall of the provider, and 22 for you, best only from your address.
- The OK of the provider. Imitated login pages can look like phishing to them, so tell them before you start.
- Your own world file, kept out of any public place. Put your own `names` and `trades` in it (at least as many as `customers` when
  multiplied, better three times as many): who knows the lists in this repository knows the trap.

## Install, update, copy

```bash
deploy/deploy.sh ubuntu@203.0.113.7 my-world.json decoy.example.com   # without a name visitors use the address
deploy/deploy.sh ubuntu@203.0.113.7 my-world.json                     # update; keeps name, secret and log, takes over a changed world
deploy/fetch.sh ubuntu@203.0.113.7                                    # copies the log and checks the seals, at least once a day
ssh -L 9180:127.0.0.1:9180 ubuntu@203.0.113.7                         # then open http://127.0.0.1:9180
```

These run on your own machine and need Go 1.27.5 or newer, `ssh` and `rsync`.

The first key of the log is shown to your machine alone and is kept in `~/.config/neverfloor/`. It is not in any log of the server.

Hints that ask automated agents for a harmless confirmation are off. To turn them on, set `HINTS=true` in `/etc/neverfloor/env` on the server,
run `systemctl restart neverfloor` and look at `systemctl status neverfloor`; updates keep it. Only the exact lines `HINTS=true` and
`HINTS=false` are valid. Put your own path and texts (`hints`) in the world file first, the built-in ones are public. Your texts must never ask
for data, credentials, changes, downloads or requests to another address: the program cannot check that.
Choose a path that does not sound like an action, such as delete or restart.
Before going back to a version without hints, take `hints` out of the world file: the old program refuses it and the decoys stay down.

## What the installation does

- an own user without a shell, a systemd service that may write to one folder only, with 256 MB of memory at most
- a firewall rule that lets this user answer but never open a connection. The service does not start without it, and the installer tries
  to get out and stops if it can
- security updates every night, with a restart at 04:00 if needed

## Cheap and free machines

- Some images refuse everything but SSH with a firewall of their own. The installer opens the three ports there; the firewall of the provider
  is yours to open.
- A machine without load or from a trial may be taken back. Copy the log often; a new machine is installed in a few minutes.
- Give the machine no rights in your account with the provider.

## Certificate

Installed with a name instead of an address, the server gets a certificate of Let's Encrypt for Argo CD and the AI gateway and renews
it by itself (`neverfloor-cert.timer`, daily look, new one when fewer than 25 days are left). The name is proven on port 443, so it needs
no further port and no token of the DNS provider; the decoys rest some seconds for it. The Kubernetes decoy keeps its own authority, as
real clusters do. By installing you accept the terms of Let's Encrypt, and the name appears in the public certificate logs for good.
`fetch.sh` fails when the last renewal failed.

## Messages

`deploy/watch.py ubuntu@203.0.113.7`, started by a timer on your own machine every few minutes, tells you on the desktop about incidents
of level 3 and 4, once a day how many there were, and when the server no longer answers. It also tells at once, but without sound, when an
address followed an instruction found in the content: probably an AI agent, but a person can do the same. That comes once per incident.
If the code in the instruction was shown to another address, the message says only that: opening a prepared link is enough for it. When an
address of the same incident uses its own code later, that is told as well. For Telegram, put the token of a bot into
`~/.config/neverfloor/telegram.token`, write to the bot, and run `deploy/watch.py pair`. The server itself sends nothing and knows no token.
Messages contain addresses, numbers, times and the names of our own places only, never text from a visitor.

Put the addresses you test from into `~/.config/neverfloor/own` on the same machine, not on the server. An IPv6 address stands for its /64.

```
# one address or network per line
192.0.2.7
198.51.100.0/24    # office
2001:db8:1:2::7
```

The daily summary then counts incidents that came only from these addresses apart, as `Own tests: 1`. All other messages still come at once
for them, marked as own address.

To run both by themselves, put this into `~/.config/systemd/user/neverfloor-watch.service`

```ini
[Service]
Type=oneshot
ExecStart=%h/neverfloor/deploy/watch.py ubuntu@203.0.113.7
```

and this into `neverfloor-watch.timer` next to it, then `systemctl --user enable --now neverfloor-watch.timer`. The same with `fetch.sh` and
`OnCalendar=hourly`; its service needs `go` in the path.

```ini
[Timer]
OnCalendar=*:0/5

[Install]
WantedBy=timers.target
```
