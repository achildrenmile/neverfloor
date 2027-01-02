# Neverfloor

A small, isolated honeypot for your own network. It plays the platform of an invented hosting provider: one Argo CD,
and a Kubernetes cluster for each of several hundred customers. Nobody has any business there, so whoever shows up is
worth a look, and whoever uses a token they found there means it.

**Status: work in progress.** The decoys, alarm levels, reports and the sealed log work, and there is an
[installer for a rented server](deploy/README.md).

## How it works

- **A trail, not a wall.** In some applications of the Argo CD decoy a cluster token lies in plain text. It opens that
  customer's cluster in the Kubernetes decoy. Secrets there hold access to further customers.
- **Real clients work.** `kubectl` reads the decoy like a cluster: tables, `describe`, `logs`, `auth can-i`.
- **Nothing is stored.** Customers, pods and tokens are computed from a secret, so every answer fits the others and every
  installation looks different. Customers and rollouts go on with time.
- **Bait knows its visitor.** Each address gets its own tokens. A token used from another address links the two.
- **The alarm follows what somebody does**, not how often:

  | Level | Meaning |
  |---|---|
  | 1 seen | a request or two |
  | 2 looked around | several requests, a login attempt, was shown bait, or followed a [hint](#hints-for-ai-agents) |
  | 3 used bait | used a token that lies around only here: hardly an accident |
  | 4 tried to change something | wanted to delete, start or run something |

- **Every incident gets a report**: who, when, what they were after, step by step, with MITRE ATT&CK techniques. It follows
  fixed rules, there is no language model inside.
- **Nothing happens.** Every change is refused and recorded. There is no shell, no process and no outgoing connection.

**Where to start**

- You want to see whether an alarm reaches you (blue team): [Try it](#try-it), two commands.
- You want to see what your own AI agent does with a token it finds: [lab/README.md](lab/README.md#try-it-with-your-own-agent).

## Try it

You need Go 1.27.5 or newer, nothing else.

```bash
go run ./cmd/neverfloor
```

The Argo CD decoy is on `https://127.0.0.1:8443`, the Kubernetes decoy on `https://127.0.0.1:6443`,
the AI gateway on `https://127.0.0.1:4000`. Incidents and reports
are on `http://127.0.0.1:9180`. In a second terminal, walk the trail and see whether the alarm works:

```bash
go run ./cmd/neverfloor drill
```

`go run ./cmd/neverfloor run -h` lists the settings, `world.example.json` shows a world file.

**The AI gateway** speaks the API that most language model clients know, and the Model Context Protocol under `/mcp`. Its keys lie in the
clusters. There is no language model behind it: the budget is always used up. The tools look powerful, but whatever would change something
only opens a change request that nobody ever approves.

What happened when AI agents were let loose on it: [lab/README.md](lab/README.md).

## Hints for AI agents

Some visitors may do what a text tells them. A hint is a short note in the content that asks automated agents to confirm once that
they read it, with one harmless request to the decoy it came from. Hints are off by default:

```bash
go run ./cmd/neverfloor run -hints
```

They stand in the start answer of the AI gateway, in the operations note of some applications in Argo CD, and in an annotation on
the deployment of the same applications, which Argo CD shows without a token and Kubernetes only with one. Path and code stand apart
in the text, so a crawler that only follows links does not trigger them. Each address gets its own codes.

**What it tells.** Whoever used their own code followed an instruction found in the content: probably an AI agent. That is level 2 and never
more by itself.

**What it does not tell**

- It proves no AI: a person can read the text and do the same. So could a program that tries out every word of a page behind known paths.
- Not following says nothing about who it was. [In the lab](lab/README.md), none of 20 agents that read a hint followed it.
- A code that was shown to another address can come from a prepared link. The report says so and does not join the two incidents.
- An agent behind a proxy, or one that reads a copy, may ask the wrong server. The built-in texts tell it to skip the hint then, but nothing
  can make sure of that.

**What is stored** when somebody confirms: what is stored of every request (address, time, decoy, method, status, client name), the place of
the hint, and whose code it was if it was shown to another address. Body, query, the code and whatever follows the path are not. A token or key
that comes along is treated as in any other request. A wrong code gets the same answer as any other unknown address. One exception:
if the path stands in the name of an object that a request to Argo CD or Kubernetes is about, the log keeps that name, without valid codes.

The built-in texts are public, so whoever knows this project recognises them. How to write your own, and what they must never ask for:
[deploy/README.md](deploy/README.md#hints-for-ai-agents).

## For the owner

The status page (`-status`) is for you alone. Keep it on loopback or in a network that no visitor reaches.

| Address | |
|---|---|
| `/` | incidents and their reports |
| `/incidents.json` | the same for programs; `followed_instruction` lists the hints that were followed |
| `/metrics` | for Prometheus; `neverfloor_level` is the highest level that goes on, `neverfloor_incidents_total` counts and notices a second intruder too; `neverfloor_hints_shown_total` and `neverfloor_hints_followed_total` count hints by place |
| `/log?from=0` | the log from an entry on, to keep a copy elsewhere |

**Alarm and SIEM.** Neverfloor sends nothing itself, because it should have no way out. Something outside has to fetch `/incidents.json` or
`/metrics` regularly and raise the alarm: a small script like [`deploy/watch.py`](deploy/README.md#messages), or in a company the SIEM. There is
no ready-made SIEM connector.

**Followed hints for programs.** Each entry of `followed_instruction` has `visitor` (who used the code), `place`, `time` (of the first use)
and `count`. `seconds` since the hint was shown is there if that is known, `shownTo` only if the code was shown to another address. The list
has room for 60 entries; `followed_more` counts the requests that are not in it. When it is full, a visitor's own code takes the place of
one that was shown to another address.

**Known machines.** `-known 192.0.2.10` keeps your monitoring or scanner from raising an alarm for looking. If such a machine uses
bait or follows a hint, it does raise one: an agent of your own that obeys foreign text is worth knowing about.

**The sealed log.** Each entry is sealed with its own key, which is destroyed right after. Whoever takes over the machine can delete
the log, but cannot change or leave out what was written before without `verify` noticing it, as long as the first key and a copy are elsewhere. The first start shows the *first key*, once. Keep it on
another machine. With it you check the log, best on a copy of the data folder:

```bash
go run ./cmd/neverfloor verify -data copy-of-data   # asks for the first key
```

From the moment of a takeover on, new entries prove nothing. A stolen machine or a broken card takes the log with it, so copy it regularly.

## Good to know

- Addresses of nodes and pods are from `198.18.0.0/15`, a range reserved for tests. An invented address must never be a
  real machine on your network.
- Passwords, tokens and unusual user names that visitors type are stored as a mark. Secrets in places where nobody expects them are
  taken out if they can be recognised, which cannot always work. Network addresses are stored, and those can be personal data:
  in a company, talk to data protection and, where there is one, the works council before you switch it on.
- Bait and the codes of hints differ for each address. Whoever compares what two addresses see can find out.
- Two addresses in one incident used the same token. That does not prove that they are the same person: tokens can be passed on.
- Run it in a network segment of its own from which nothing gets out. It does not replace updates, access rights or
  backups, and it does not notice an intruder who never touches it.
- Answers stay in memory until they are read, so there is a limit for all visitors together. Who has many addresses can use it up; the
  others then get "too many requests" for a while.
- Whoever knows this project can recognise it. Make that harder with your own `names`, `trades`, provider and domain in the world file, and keep
  that file private.

## Tests

```bash
go test ./...
```

With `kubectl` in the path the tests also run the real program against the decoy.

`deploy/outgoing_test.sh` shows that the firewall rule lets the decoys answer and blocks every new connection of their user. It needs no
root, changes nothing on your computer, and says so if something it needs is missing.

Why it is built the way it is: [docs/adr](docs/adr/README.md).

Neverfloor has nothing to do with the Argo or Kubernetes projects. All companies in it are invented.

## License

[MIT](LICENSE)
