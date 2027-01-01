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
deploy/deploy.sh ubuntu@203.0.113.7 my-world.json   # the same again for an update
deploy/fetch.sh ubuntu@203.0.113.7                  # copies the log and checks the seals, once a day
ssh -L 9180:127.0.0.1:9180 ubuntu@203.0.113.7       # then open http://127.0.0.1:9180
```

The first key of the log is shown to your machine alone and is kept in `~/.config/neverfloor/`. It is not in any log of the server.

## What the installation does

- an own user without a shell, a systemd service that may write to one folder only, with 256 MB of memory at most
- a firewall rule that lets this user answer but never open a connection. The service does not start without it, and the installer tries
  to get out and stops if it can
- security updates every night, with a restart at 04:00 if needed

## Oracle Cloud

- Shape `VM.Standard.E2.1.Micro`, image Canonical Ubuntu 24.04. Always Free machines only exist in the home region, which is chosen when the
  account is made.
- Add ingress rules for 443, 6443 and 4000 (TCP, source `0.0.0.0/0`) to the security list of the subnet. The firewall inside the image is
  opened by the installer.
- Oracle may take back Always Free machines that are idle for seven days. Copy the log every day; a new machine is installed in a few minutes.
- Give the machine no rights in the account: no instance principals, no dynamic group.

## Certificate

Installed with a name instead of an address, the server gets a certificate of Let's Encrypt for Argo CD and the AI gateway and renews
it by itself (`neverfloor-cert.timer`, daily look, new one when fewer than 25 days are left). The name is proven on port 443, so it needs
no further port and no token of the DNS provider; the decoys rest some seconds for it. The Kubernetes decoy keeps its own authority, as
real clusters do. By installing you accept the terms of Let's Encrypt, and the name appears in the public certificate logs for good.
`fetch.sh` fails when the last renewal failed.

## Messages

`deploy/watch.py ubuntu@203.0.113.7`, started by a timer on your own machine every few minutes, tells you on the desktop about incidents
of level 3 and 4, once a day how many there were, and when the server no longer answers. For Telegram, put the token of a bot into
`~/.config/neverfloor/telegram.token`, write to the bot, and run `deploy/watch.py pair`. The server itself sends nothing and knows no token.
Messages contain addresses, numbers and times only, never text from a visitor.
