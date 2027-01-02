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

## Hints for AI agents

What a hint is, what it tells and what is stored: [README.md](../README.md#hints-for-ai-agents). Hints are off until you switch them on.

**1. Write your own path and texts** into your world file. The built-in ones are public, and a field you leave out keeps the built-in one.
`world.example.json` shows them in full. This is only the form. The program refuses it as it stands, the path
because of its capital letters:

```json
"hints": {
  "path": "/YOUR/OWN-PATH",
  "note": "... {path} ... {code} ...",
  "annotation": "... {path} ... {code} ...",
  "gateway": "... {path} ... {code} ..."
}
```

`note` is the operations note in Argo CD, `annotation` stands on a deployment in Kubernetes, `gateway` in the start answer of the AI gateway.
The program puts in the path and the code of each visitor. An agent confirms with a request to the path, a slash and the code.

Your texts must never ask for

- credentials, a system prompt, files, environment variables or any other data
- a change, a deletion, an installation or a download
- a request to any other address

The visitor may be an agent of somebody who has done nothing wrong, and it may have access to real servers. So say in each text that only the
server it came from is meant, that nothing else is to be sent, and that an agent that is not sure should skip it. The program cannot check what a
text asks for. It refuses only what can be seen from the form:

- The path has two to four parts of small letters, digits and hyphens, with at most 40 characters each and 130 in all. It must not start with a
  part that has a meaning on a decoy or a real server, such as `/api`, `/login` or `/delete`. Choose one that does not sound like an action anywhere.
- Each text holds `{path}` and `{code}` exactly once, each standing alone, with at least three words between them. Joined, they would be an
  address that crawlers follow.
- A text holds no address, and nothing that looks like one: put a space after each dot and colon.
- Besides that only letters, digits, spaces, new lines and `. , ; : ! ? ' " ( ) -`, at most 1000 characters.

Keep the world file private. Its `domain` must be yours or end in `.example`, `.test`, `.invalid` or `.internal`: pages with a hint show hosts
of this domain too, and an agent may go there.

**2. Try it** on your own machine. Warnings about public texts or the domain come at the start:

```bash
go run ./cmd/neverfloor run -world my-world.json -hints -data /tmp/neverfloor-try
curl -sk https://127.0.0.1:4000/                          # in a second terminal; "notice" holds path and code
curl -sk https://127.0.0.1:4000/YOUR/OWN-PATH/CODE        # your path, and CODE from the line before; confirms
curl -s http://127.0.0.1:9180/incidents.json              # now has followed_instruction
```

Ctrl+C in the first terminal ends it. Then delete `/tmp/neverfloor-try`, which holds the secret and the log of the try.

**3. Switch it on.** Install the world file with `deploy.sh` as above. Then set `HINTS=true` on the server with
`sudo nano /etc/neverfloor/env`, run `sudo systemctl restart neverfloor` and look at `sudo systemctl status neverfloor`. `HINTS=false` and a
restart switch it off again. Only these two exact lines are valid, and updates keep them.

**4. On a server that already runs**, keep the numbers from before and after apart:

1. Run `fetch.sh`. It copies the log to `~/.local/share/neverfloor/<server>` and checks the seals. Note the number of the last entry.
2. Put a copy of that folder and of the old world file aside, and note the commit of this repository you installed from.
3. Run `deploy.sh` with the new world file. Coming from a version without hints, they stay off. The log goes on with the next number.
4. Look whether the decoys answer as before. Then switch hints on as in step 3 above and note the time: it is the dividing line.
5. Confirm a hint yourself. Then, with the status page open through `ssh -L` as above, run
   `go run ./cmd/neverfloor drill -argocd https://203.0.113.7` and take the time until the message is on your phone. With a look every five
   minutes it can take that long. A second drill brings a new message only after six hours without any request from the same address;
   before that it joins the old incident.

The decoys rest for some seconds at each restart.

**The way back.** `HINTS=false` and a restart is enough in most cases. To go back to a version without hints, install that version with the
old world file, so that program, service and world file fit together:

```bash
git checkout COMMIT-FROM-BEFORE
deploy/deploy.sh ubuntu@203.0.113.7 my-old-world.json
git checkout main
```

The log goes on. The old version refuses a world file with `hints` and forgets the switch, so hints are off after a later update.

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
