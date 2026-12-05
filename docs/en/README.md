<p align="center"><img src="../images/logo.svg" width="96" alt="HawFlag"></p>

# HawFlag User Guide

> Capture the flag, bite by bite.

[中文](../zh/README.md) · [English](../en/README.md) · [日本語](../ja/README.md) · [한국어](../ko/README.md)

HawFlag is a multi-agent CTF solver: you hand it challenges (added manually or imported from platforms such as CTFd / GZCTF), and it has several LLM agents work on them in parallel. They run commands in isolated working directories (or a Docker sandbox), analyze attachments and submit flags, while the web console shows every step live. Once a challenge is solved, a writeup is generated automatically.

![Overview](../images/en/dash.png)

> The challenges, logs and costs in the screenshots are demo data.

## Contents

1. [Deployment](#1-deployment)
2. [First run: set the admin password](#2-first-run-set-the-admin-password)
3. [Five-minute quick start](#3-five-minute-quick-start)
4. [Interface overview](#4-interface-overview)
5. [Pages](#5-pages)
6. [Challenge details and manual control](#6-challenge-details-and-manual-control)
7. [Writeups](#7-writeups)
8. [Configuration](#8-configuration)
9. [Accounts, roles and security](#9-accounts-roles-and-security)
10. [Command line](#10-command-line)
11. [FAQ](#11-faq)

---

## 1. Deployment

### Option 1: Docker (recommended)

Requires Docker and Docker Compose. The image ships with common CTF tools (pwntools, pycryptodome, gmpy2, z3, gdb, strace, binwalk, exiftool, zbar, socat, 7z, etc.), and agent commands run inside the container, isolated from your machine.

```bash
git clone <repo-url> hawflag && cd hawflag
docker compose up -d                 # the first run builds the image, which takes a few minutes
docker compose logs hawflag        # shows the "setup code" needed on first run
```

Then open <http://127.0.0.1:8899>.

- **Data** (challenges, settings, logs, accounts) is stored in `./hawflag-data` in the project directory and survives container removal.
- **Port**: by default it is published only on `127.0.0.1:8899`. To share it with teammates, change the port mapping in `docker-compose.yml` to `"8899:8899"` and add a startup command:

  ```yaml
  command: ["hawflag", "serve", "--host", "0.0.0.0", "--port", "8899", "--data", "/data",
            "--allow-host", "<IP or domain you use to access it>"]
  ```

  When exposing it, put an HTTPS reverse proxy in front.
- **Predefined admin** (if you don't want to set it up in the browser): uncomment and fill in these lines in `docker-compose.yml`

  ```yaml
  environment:
    HAWFLAG_ADMIN_USER: admin
    HAWFLAG_ADMIN_PASSWORD: "replace with your own strong password (at least 8 characters)"
  ```

  This only takes effect while no account exists; change the password in the web UI after that.
- **Health check**: the image includes a HEALTHCHECK, so `docker ps` shows `healthy`.
- **Upgrade**: `git pull && docker compose up -d --build`; the data directory is kept as is.
- **Using external agents in the container** (Claude Code / Codex): the container can't see CLIs installed on your machine, and the default image doesn't include them (Node.js is fairly large), so install them in the image and log in:

  ```bash
  cp .env.example .env               # its COMPOSE_FILE line layers on docker-compose.agents.yml
  docker compose up -d --build       # installs claude and codex at build time
  ```

  Then bring in a login (uses your subscription, not API billing):
  - **Claude Code**: on your machine run `claude setup-token`, put the token it prints after `CLAUDE_CODE_OAUTH_TOKEN=` in `.env`, then run `docker compose up -d`.
  - **Codex**: log in once inside the container: `docker compose exec hawflag codex login --device-auth`, and confirm in the browser. The login is stored in `./hawflag-data/codex-home` and survives rebuilds.

  If you'd rather not use a subscription, enter an API key on the external agent card instead. `.env` and `hawflag-data` contain your credentials; don't commit or share them.

### Option 2: Local Python

Requires Python 3.9 or later.

```bash
cd HawFlag
python3 -m venv .venv && source .venv/bin/activate      # Windows: py -3 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -e .
hawflag serve                      # defaults to http://127.0.0.1:8899, data directory ./hawflag-data
```

In local mode, agent commands run directly on this machine, so enabling the Docker sandbox under **Settings → Command sandbox** is strongly recommended (see [8.9](#89-command-sandbox)). Windows / macOS / Linux are supported; on Windows, Git Bash is preferred, with PowerShell as the fallback.

Common startup options:

| Option | Description |
|---|---|
| `--port 8899` | Port |
| `--host 0.0.0.0` | Listen on all interfaces (for remote access; by default only localhost) |
| `--allow-host <IP or domain>` | Allow access via this address (required for remote access; can be repeated) |
| `--data <dir>` | Data directory |
| `--no-login` | Single-user mode, no login required. Only for temporary local use |

---

## 2. First run: set the admin password

The console lets agents run commands on the machine, so **login is required**. The first time you open it, you land on the **First run** page:

![First run](../images/en/setup.png)

1. Enter the admin username (default `admin`) and password (at least 8 characters, entered twice).
2. Enter the **Setup code**. It is printed only in the terminal that started the console (for Docker, use `docker compose logs hawflag`); the terminal also prints a link that fills the code in automatically when opened on the same machine. This prevents someone else from making themselves admin before you do. Too many wrong setup codes are temporarily rejected.
3. Click **Create admin and continue** to enter the console.

After that, you need to log in every time:

![Log in](../images/en/login.png)

Teammates' accounts are created by an admin on the **Team** page (see [5.8](#58-team)).

---

## 3. Five-minute quick start

1. **Configure models**: **Settings → Model library** → **Add model**, pick a provider (the API URL and model name are filled in automatically), enter the API key, click **Test connection** to confirm it works, then click **Save settings** at the bottom.
2. **Add challenges**: on the **Challenges** page → **Add challenge**, fill in the name, description and remote address, and drop in attachments; or add a CTFd / GZCTF connection under **Settings → Platform connection** and use **Import from platform** to bulk-import.
3. **Start solving**: click **Start** at the top right. The board, worker panel and live log on the Overview page start updating.
4. **Check results**: solved flags appear on the **Flag** page; with a platform connected they are submitted automatically. A writeup is generated automatically for each solved challenge.

On first open, the top of the Overview page lists the **Before you start** steps; the list hides itself once they're done.

---

## 4. Interface overview

- **Left navigation**: nine pages (**Overview**, **Challenges**, **Activity**, **Shared clues**, **Flag**, **Model stats**, **Category guides**, **Team**, **Settings**); the numbers on the right are counts. At the bottom are **Jump to…**, the language switcher (中 / EN / 日 / 한), the theme switcher (**Follow system** / **Light** / **Dark**) and the version number.
- **Top bar**: current competition (switchable, and you can create a new one), run status, time left, solved count, score, cost / budget, token usage and active workers; on the right are the current user, change password, log out, the desktop notification toggle and the **Start** / **Stop** button.
- **Alert bar**: when a command is awaiting approval, a model is unavailable, solving has auto-stopped and so on, an alert appears below the top bar, and you can approve or deny right there.
- **Jump to…** (⌘K / Ctrl+K): type a keyword to jump to a page or challenge, or run common actions (add a challenge, sync the platform, switch theme and language…).

  ![Jump to](../images/en/palette.png)

- **Keyboard shortcuts**: `1`–`9` switch pages, `/` focuses the current page's search box, `Esc` closes the drawer or dialog, `Ctrl/⌘ + Enter` sends a hint from the challenge drawer, and `?` shows the shortcut list.
- **Dark theme**:

  ![Dark theme](../images/en/dash-dark.png)

- **Mobile**: on narrow screens the navigation becomes a horizontal bar at the top, and the language and theme switchers move to the top bar.

  <img src="../images/en/mobile.png" width="320" alt="Mobile">

- **Four UI languages**: 中文, English, 日本語 and 한국어, following the browser language by default. Content such as challenge names, agent output and writeup text is not translated.

---

## 5. Pages

### 5.1 Overview

![Overview](../images/en/dash.png)

- **Board**: one column per category, each sorted by points from low to high. Card color and icon show the status: **Running** (orange dot), **Solved** (dark card + check mark, shows the flag), **Stuck** (diamond), **To do** (hollow circle), **Paused** (‖), **Gave up** (×, name struck through). Cards also show points, solves, difficulty and cost so far. Click a card to open the challenge details.
- **Progress**: two curves for solved count and total cost. If a competition end time is set, the shaded area is the time left; if a total budget is set, a budget line is drawn.
- **Workers**: which challenge each worker is on, current step, model, spend and what it's doing right now.
- **Live log**: recent activity; click **All activity** to go to the Activity page.

### 5.2 Challenges

![Challenges](../images/en/chal.png)

- At the top, filter by status (**All** / **Running** / **Stuck** / **To do** / **Paused** / **Solved** / **Gave up**), category and name, and sort by priority, id, points, solves, cost or status.
- After selecting several challenges you can bulk **Pause, Resume, Abort current run, Reset & retry, Delete**, or under **More…** bulk **Set model**, **Set category** or **Set priority**. Manually changed priorities are not overwritten by automatic triage.
- **Add challenge**:

  ![Add challenge](../images/en/chal-add.png)

  The category can be **Auto-detect**, letting the triage model decide; if **Model (optional)** is left empty, the model is chosen by the routing rules. Attachments can be multi-selected or dragged in; zip / tar archives are extracted safely (with size and count limits).
- **Import from platform**: pick a platform connection, optionally check **Skip solved challenges**. Deduplicated by challenge id, so you can re-import repeatedly to pick up new ones. Challenges that hit a temporary platform error are not imported as empty challenges; they are retried on the next sync.

### 5.3 Activity

![Activity](../images/en/act.png)

Every step of every agent: thinking, commands, output, submissions, flags, help requests, notes, summaries, approvals and injection warnings. Filter by challenge, type and keyword; scrolling back through history isn't interrupted by new entries, and the bottom shows how many new ones arrived. Long output is collapsed; click **Expand** to see it.

### 5.4 Shared clues

![Shared clues](../images/en/facts.png)

Findings agents record with `record_fact` (credentials, endpoints, techniques, artifacts, etc.), plus clues you add manually. The scope can be **Global** (visible to all challenges) or a single challenge; pinned clues are listed first when an agent starts.

### 5.5 Flag

![Flag](../images/en/flags.png)

All solved flags, points, who solved them and the cost. Use **Copy all** or **Export CSV**; the language tags in the **Writeup** column open the writeup in that language, and the top right lets you export all writeups by language.

### 5.6 Model stats

![Model stats](../images/en/models.png)

Per **Model × category**: attempts, solves, solve rate, average steps / time, tokens, cost, cost per solve and give-ups, filterable to the **Last 24 hours** / **Last 7 days**. Below are recommendations based on the stats, which you can apply in one click to the per-category routing (see [8.2](#82-routing)).

### 5.7 Category guides

![Category guides](../images/en/skills.png)

One solving guide per category (web / crypto / reverse / pwn / misc / car), included in the agent's prompt. Admins can edit them directly on the page; changes apply from the next run. **Restore built-in** reverts to the default content.

### 5.8 Team

![Team](../images/en/team.png)

Here admins create accounts for teammates, change roles, disable accounts, reset passwords and view the **Audit log** (who did what, when and from where, including logins, approvals and setting changes). See [9](#9-accounts-roles-and-security) for roles.

---

### 5.9 Toolbox

![Toolbox](../images/en/tools.png)

This is where third-party solving tools are managed. When a run starts, HawFlag tells the agent which tools are installed, which are not, and where custom tools live (both the built-in solver and external agents get this), so it doesn't try commands that don't exist or spend time installing things on the fly.

- **Solving tools**: about 80 common tools grouped into General / Web / Crypto / Pwn / Reverse / Forensics & stego, each marked installed or not installed. Tools tagged **Basic** ship in the default Docker image (pwntools, gdb, nmap, sqlmap, tshark, binwalk, steghide, Pillow, and so on); the rest (ffuf, angr, zsteg, volatility3, hashcat, ffmpeg…) are installed on demand.
- **Installing** (admins): click **Install** on a row, or **Install missing basic tools** to get the basic ones at once. To have everything, click **Install everything**: it queues every tool in the catalog that can be installed automatically (there are many and they are large, so expect well over ten minutes and several GB of disk; you can keep working meanwhile, and manual-install tools are not included). Installs are queued in the background, and **Log** shows the output. Only the package names written in the catalog are ever run: apt on Docker / Linux (root), Homebrew on macOS, pip for Python libraries, gem for Ruby tools. Tools with no install method on this machine show **Manual install** with instructions (for example Ghidra, jadx, SageMath, radare2).
- **Reinstall after rebuild**: with Docker, tools installed from the toolbox are lost when the container is recreated. With this switch on (the default), they are reinstalled in the background at startup; to keep them in the image permanently, add the packages to the Dockerfile and rebuild.
- **Custom tool packages** (admins): upload a zip / tar.gz or a single program and give it a name, description and usage. Files are extracted to `<data dir>/toolbox/custom/<name>/`, and that directory (and its `bin/`) is added to the PATH of commands; the description and usage are passed to the agent as written. Only upload programs you trust: the agent will run them directly.
- **What is detected**: without the command sandbox, detection runs on the machine HawFlag is on (the HawFlag container in a Docker deployment). With the Docker command sandbox on, commands run in the sandbox image, so that image is what's detected; tools then have to be installed in the image (rebuild it), installing from the page is disabled, and custom tool packages are mounted read-only at `/opt/hawflag-tools` in the sandbox. After installing a tool by hand, click **Re-detect**.

## 6. Challenge details and manual control

Click any challenge to open its details on the right:

![Challenge details](../images/en/drawer.png)

- **Top actions**: **Pause** / **Resume**, **Abort current run** (ends only the current attempt), **Reset & retry** (clears the flag and returns it to to-do, for "falsely solved" cases), **Mark solved** (optionally with a flag), **Delete**.
- **Overview**: remote address, description and existing hints. Write your idea in **Send a hint to the agent** and **a running agent gets it on its next step**; if none is running, it's included next time.
- **Attempts**: model, worker, result, steps, tokens, cost and duration of each solving session; unsolved ones have a **Summary** (what was tried, what was ruled out, what's next), which the next agent to take over will use. Reinforcement / retry sessions show their **Assigned direction**; sessions run by an external agent (Claude Code / Codex) carry a purple marker.
- **Process**: lays the solving log out as a timeline, easier to read than a line-by-line log. Each "step" is a card (the thought → the command run → its output), with memory / direction / review / submit events shown as nodes in between. Workers currently on the challenge appear at the top (step number, progress bar, elapsed time, cost, the command running now), refreshed live. This is the clearest view of what the agent is doing.

  ![Attempts](../images/en/drawer-attempts-run.png)

- **Key facts**: offsets, addresses, leaks, keys, vulnerabilities and intermediate results confirmed for this challenge, plus **Ruled-out directions** (see [6.1](#61-key-facts-structured-memory)). You can also add, edit and delete entries here by hand.

  ![Key facts](../images/en/drawer-findings.png)

- **Attachments**: auto-detected attachment types; archives list their contents.
- **Ask**: ask a bystander model about the current state of this challenge (where it's stuck, what directions were tried, what an error means). It answers from this challenge's solving log and **does not interrupt or reach the agent that is solving** — to steer the agent, use "send a hint" on Overview instead. Questions and answers are recorded in the activity feed (types "Ask" / "Answer"). It uses the review / cheap model from Routing, and the cost counts toward the cumulative cost.
- **Log**: this challenge's own live log.

  ![Log](../images/en/drawer-log.png)

- **Writeup**: see the next section.

**High-risk command approval**: when an agent wants to run a command such as deleting the home directory, formatting a disk or reading local credentials, it pauses first and the command appears in the alert bar at the top; click **Approve** or **Deny**. Requests not handled in time are treated as denied.

The hint list marks where each hint came from: **Teammate** (a person), **Platform**, **Reviewer advice** or **Planner advice**.

### 6.1 Key facts (structured memory)

Each time an agent confirms something important (ret offset, libc base, a key fragment, a vulnerability, an intermediate result), it uses `remember` to save it to this challenge's **Key facts**; ruling out a direction is recorded too (**Ruled-out directions**). Only one entry is kept per kind and name; saving it again updates it.

- Every time an agent starts, this list is part of its opening message, so later workers don't have to start from scratch.
- When the conversation gets too long and is trimmed, the list is put back into the conversation, so it **isn't lost along with old messages**.
- Entries of type **Finding** appear in Activity; the **Key facts** tab in the challenge details updates live.

### 6.2 Reinforcement directions

When reinforcing (sending a second worker to the same challenge) or retrying (the challenge has failed before), HawFlag first has a cheap model look over the earlier summaries, key facts, wrong flags and what teammates are currently working on, then assigns the new worker a **different direction**: what to do, what to get first, and which paths not to take again.

- The new worker's opening message has two parts: "your assignment" and "what teammates are doing (don't repeat it)".
- Entries of type **Direction** appear in Activity, and the worker panel shows each worker's direction.
- If the planner model errors or times out, no direction is assigned and reinforcement goes ahead as usual.
- You can turn it off under **Settings → Solving strategy**; the model used for planning is chosen under **Settings → Routing** (see [8.2](#82-routing)).

### 6.3 Review

Once a session has been running for a while (by default after 8 minutes and at least 12 steps, then every 6 minutes), another model looks only at its recent actions, the key facts and its assigned direction, and judges: on the right track / should change direction / should cut losses.

- If it decides the session should change direction or cut losses, it sends a **Reviewer advice** hint to the challenge, which a running agent gets on its next step. Review **only gives advice and never forcibly stops** a session.
- Each review adds an entry of type **Review** to Activity.
- Planning and review costs count toward the total cost and budget.
- Sessions run by external agents are not reviewed for now.

### 6.4 External-agent recovery

External agents (Claude Code / Codex) are separate CLI processes that occasionally crash mid-run, drop their connection, or are interrupted by a model-API error. HawFlag does not immediately count the attempt as a failure:

- **Reopen the session and continue**: after an abnormal exit it first tries to resume the same session (with a line telling it to continue from where it was and not repeat work); if it cannot resume, it opens a fresh session and reminds it that the working directory may hold scripts and notes left by the previous run. At most 2 reopens per attempt. A run that fails before taking a single step (not logged in, wrong API key, bad args) is still treated as an environment problem, so no retry is wasted on it.
- **Recognize "soft" failures**: some failures aren't a process crash but the model service refusing the request — the CLI prints an API error (rate limit, overload) or a safety-classifier refusal (e.g. a legitimate CTF exploit misjudged, returning `[cyber]`) as text and then exits "cleanly". HawFlag recognizes this output and does not treat it as an ordinary unsolved finish. Transient errors (rate limit / overload) go through the reopen above; a safety refusal **skips the reopen** (retrying the same model would be refused again) and hands the challenge straight to another model.
- **Hand off to another model**: if the external agent keeps erroring on a challenge (or the CLI it routes to is temporarily unavailable) and the model library has an ordinary model with an API key, that challenge automatically switches to the ordinary model (the built-in solver) and carries on, instead of being stuck on an agent that doesn't work. The counter resets once solved. You can turn this off under **Settings → Strategy → Hand off to another model when the external agent errors**.

### 6.5 Category-specific tools

Besides the general tools such as running commands and reading / writing files, agents for each category have dedicated tools (all going through the same sandbox, approval and timeout as normal commands):

| Category | Tools |
|---|---|
| pwn | `checksec`, `elf_info` (architecture, protections, PLT/GOT, dangerous functions), `cyclic` / `cyclic_find`, `rop_gadgets`, `gdb_batch` |
| crypto | `crypto_identify` (identifies encoding / hash / ciphertext formats), `rsa_attack` (small-exponent root, Fermat, Wiener, common modulus, known factors, etc.), `factor` |
| web | `http_request` (request history is saved to `http_history.jsonl` in the working directory), `http_history` |
| reverse | `disasm`, `strings_grep`, `elf_info`, `carve` |
| misc | `carve` (finds files embedded in a file), `stego_scan` (trailing data, embedded archives, metadata) |

If a program is missing on this machine (for example ROPgadget or gdb), the tool tells you how to install it instead of failing. The Docker image already includes them.

---

## 7. Writeups

![Writeup](../images/en/writeup.png)

After a challenge is solved, HawFlag turns its solving log (the reasoning, commands, key output and submissions of the solving session, plus summaries of earlier failed attempts and teammate / platform hints) into a Markdown writeup.

- **Four languages**: 中文, English, 日本語 and 한국어 are stored separately; switch between them at the top of the **Writeup** tab in the drawer. Languages with a writeup have a green dot; one being generated has an orange dot.
- **Generate / regenerate**: for a missing language click **Generate writeup**; existing ones can be **Regenerate**d. This usually takes 30 seconds to a minute.
- **Edit**: click **Edit** to modify the Markdown directly; after saving it is marked **Edited by hand**.
- **Copy / download**: copy the Markdown or download a `.md` file.
- **Automatic generation**: enable it under **Settings → Writeup** (on by default, Chinese) and choose which languages to generate. Generation runs in the background and doesn't take up solving workers.
- **Export all**: the top right of the **Flag** page or **Settings → Writeup** exports all writeups in one language as a single Markdown file with a table of contents.
- **Only what's in the log**: commands and output are never made up, and passwords, cookies, tokens and API keys in the logs are masked. Challenges solved by teammates or marked manually, with no local solving log, can't get a writeup.
- **Cost**: uses the writeup model from **Routing** (or the default solver model if none is set), and the cost counts toward the total; once the total budget is reached, automatic generation stops, while manual generation is not limited.

---

## 8. Configuration

The **Settings** page has a section list on the left; click **Save settings** at the bottom when you're done (the save bar tells you whether there are unsaved changes). Settings are stored per competition workspace.

### 8.1 Model library

![Model library](../images/en/config-models.png)

Add as many models as you like, each with its own provider and key. Choosing a provider fills in the API URL and model name; any OpenAI-compatible endpoint (local models, relay services) works too. Optional settings: input / output price (for cost estimates and budgets), max output tokens, max concurrency, image input support and parameter style (reasoning models). **Test connection** makes a real call to the model using what is currently on the card, so you don't need to save first (a blank key reuses the saved one; after changing the Base URL you must enter the key again). **Fetch list** calls the endpoint's `/models` and puts the available models in a dropdown next to Model; some endpoints don't provide a list, in which case just type the model name.

#### External agents (Claude Code / Codex)

Besides models called through an API, the model library can also hold **external agents**: click **Add external agent**, or switch the top of a card to **External agent**. For challenges routed to it, the worker doesn't run HawFlag's own solving loop; instead it starts Claude Code or the Codex CLI in headless mode in the challenge's working directory to solve it.

- **What it can use from HawFlag**: through MCP it can submit flags, record and read key facts, record shared clues, check for new hints, ask for help and give up. Its opening message is the same as the built-in solver's: the challenge, attachments, key facts, assigned direction, earlier summaries and existing hints.
- **You can follow along**: its thinking, commands and output are written live to Activity and the challenge's log; steps, tokens and cost (Claude Code reports its own cost; Codex is estimated from the prices on the card) count toward model stats and budgets.
- **Stopping and hints**: Stop, abort, pause, per-challenge and total budgets, and timeouts all end it (together with every process it started). If it ends without solving and you sent a new hint in the meantime, it runs another round in the same session with the hint.
- **Fields**: **Agent** (Claude Code / Codex CLI), **Command path (blank = look up on PATH)**, **Model (optional, blank = CLI default — click Get available models to pick from common choices, or type an alias like opus/sonnet or a full model ID)**, **Extra command-line arguments**, **Timeout per attempt (minutes)**, **Budget per attempt** (Claude Code only), **Permissions**, **API key (optional)** (blank = use the CLI's own login), **Run inside the command sandbox container**.
- **Detect local agents**: checks whether `claude` / `codex` is installed on this machine and which version; if not, it shows the install command. For external agents, **Test connection** only checks that the command can be found and doesn't actually call the model.
- **Solving only**: external agents can only be chosen as solver models (default, per category, per challenge); they are never used for triage, planning, review or writeups, and never join the failover pool.

**Security (read this)**: commands from an external agent are run by the agent itself, so HawFlag's high-risk command approval doesn't apply to them.

| Permissions | Claude Code | Codex |
|---|---|---|
| Auto-accept edits in the working directory, allow commands (default) | Edits inside the working directory are accepted automatically; **commands are not confined to the working directory** and can run anything as your OS user | Writes are confined to the working directory (Codex's own sandbox); reads and network access are not restricted |
| Skip all permission prompts | It can do anything your user can, with no confirmation | Same |

For isolation, tick **Run inside the command sandbox container**: this requires **Command sandbox** set to Docker with the network set to **Unrestricted** (the CLI needs to reach the model API), the CLI installed in the image (build with `--build-arg INSTALL_AGENTS=1`, see [1. Deployment](#1-deployment)), and an API key on the card (the container doesn't have your machine's login).

### 8.2 Routing

![Routing](../images/en/config-routing.png)

Decides which model solves which challenge. Priority: per-challenge > stats-based > per-category > default solver model.

- **Triage model**: determines category, difficulty and priority for new challenges; a cheap, fast model is fine.
- **Writeup model**: the model used for writeups; empty means the default solver model.
- **Planner model**: assigns directions on reinforce / retry (see [6.2](#62-reinforcement-directions)); empty reuses the triage model.
- **Reviewer model**: reviews running sessions (see [6.3](#63-review)); empty reuses the triage model.
- External agents only appear under **Default solver model** and **Per category**.
- **Failover pool**: checked models serve as fallbacks in order; when the main model fails it switches automatically, and they are also rotated when reinforcing hard challenges.
- **Stats-based routing**: **Off** / suggestions only / **Auto** (pick each category's model from stats); **Optimize for** can be **Solve rate** or **Value**, and **Min attempts** prevents misjudging from too few samples.

### 8.3 Platform connection

![Platform connection](../images/en/config-platforms.png)

Supports CTFd, GZCTF and **Custom (generic JSON API)**. All you need is the URL and the whole cookie copied from the browser (CTFd can also use an access token). Once connected you can import challenges and auto-submit flags (rate-limited per platform; wrong flags are not resubmitted), and challenges the platform shows as solved by your team are stopped automatically. When a connection is renamed, imported challenges follow the new name.

**Detecting the API with an AI model**: for platforms other than CTFd and GZCTF you do not have to write the API mapping by hand. Choose the **Custom** platform type, fill in the URL and cookie, tick **Detect the API automatically with an AI model** and click **Start detection**:

![AI detection of a platform's API](../images/en/config-platforms-ai.png)

- **What happens**: HawFlag first checks whether the site is CTFd or GZCTF (if so it switches to the built-in type and no model is used). Otherwise it reads the home page and front-end scripts, probes common endpoints, hands the evidence to the model, and then **actually fetches the challenges once** with the config the model proposed. Only a config that returns challenges counts; if it does not, the model is asked to fix it and try again.
- **The result**: the page lists the number of challenges found and the first few (name, category, points, attachment count) so you can check them. A detected platform is added to the **Platform type** list (named after the connection name you typed, or the site title), so you can simply pick it for later connections and competitions. **Remove from platform types** deletes it; connections already using it are not affected.
- **Safety**: the cookie is never sent to the model, and requests carrying it go only to the site you entered. Detection only reads, never writes.
- **Model and cost**: the default solver model from **Routing** is used. One detection usually takes a few model calls; the cost counts toward the cumulative cost and is shown on the page.
- **Limits**: the flag submit endpoint cannot be verified in advance (that would mean submitting a wrong flag), so it is inferred from the front-end scripts. Watch the result of the first submission and use **View / edit mapping** if it is wrong. Platforms that render challenges straight into HTML with no JSON API cannot be detected, and platforms that require signed requests or a CAPTCHA on submit will not work even when detected.

### 8.4 Solving strategy

![Solving strategy](../images/en/config-strategy.png)

Number of concurrent workers, max steps per challenge, command timeout, command shell, reinforce when idle (and after how long / how many failures reinforcement is allowed), per-challenge budget, history limit, whether to use platform points and solves when picking challenges, whether to auto-extract attachments, and the flag regex.

The max number of workers on one challenge at once (reinforcement cap, default 2) and whether an external agent that errors is handed off to another model (see [6.4](#64-external-agent-recovery)) are set here too.

There are also switches and timing for reinforcement directions and review: **Assign distinct directions on reinforce / retry**, **Review running sessions**, **Start reviewing after (minutes)**, **Review interval per session (minutes)** and **Minimum steps before review**.

### 8.5 Time & budget

![Time & budget](../images/en/config-time.png)

Competition end time (stops automatically at the deadline; for a while before the end it enters "sprint": no new untouched hard challenges are started, and any running challenge can be reinforced) and total budget (stops automatically when reached).

### 8.6 Platform sync

![Platform sync](../images/en/config-sync.png)

Periodic sync while running: new challenges are imported automatically, challenges solved by teammates are stopped, and new platform hints are forwarded to the agents working on them. When the platform rate-limits, the sync interval is lengthened automatically.

### 8.7 Writeup

![Writeup settings](../images/en/config-writeup.png)

Whether to generate a writeup automatically after a solve, which languages to generate, and exporting all writeups by language.

### 8.8 Notifications

![Notifications](../images/en/config-notify.png)

Supports Feishu, DingTalk, WeCom, Telegram, Slack, Discord, Bark, ServerChan and generic webhooks. Each channel can choose which events it subscribes to (**Solved**, **Gave up**, **Help request**, **New challenge**, **Solved by teammate**, **Run finished**, **Auto-stopped (time/budget)**, **Command awaiting approval**, **Possible prompt injection**) and whether to **Include the flag**. Telegram and self-hosted bots also accept **replies**: replying to a notification sends a hint to that challenge, and `/approve` approves commands. Messages are truncated to each channel's length limit, and special characters are escaped for Markdown channels.

### 8.9 Command sandbox

![Command sandbox](../images/en/config-sandbox.png)

When enabled, each solving attempt gets its own Docker container: the working directory is mounted at `/work` and attachments are mounted read-only at `/attachments`; the network can be **Unrestricted**, **Challenge target only** or **No network**; CPU, memory and process count are limited; the container is removed when the attempt ends. Build the image from the project's bundled Dockerfile (`docker build -t hawflag .`). **Check Docker** confirms the environment works, and **Remove leftover containers** cleans up containers left behind by abnormal exits.

### 8.10 Public VPS

![Public VPS](../images/en/config-vps.png)

Some challenges need an outbound endpoint with a public address: receiving data the target connects back with (reverse shells, out-of-band callbacks from blind injection / SSRF / XSS), hosting a payload file for the target to download, or standing up a temporary publicly reachable service to verify something. Once a VPS is configured, the agent gains two tools: `vps_exec` (run a command on the VPS; `background=true` keeps it listening in the background) and `vps_upload` (push a file from the working directory).

- **Setup**: fill in host, port, username, and paste an SSH **private key** (key auth only), then enable it. Optional: a public address (for the agent to connect back to, when it differs from the host), the range of ports you can listen on, the working directory on the VPS, and a note for the agent (what's installed, any domain). Click **Test connection** to confirm.
- **Safety**: after saving, the key shows only as "configured"; each use writes it to a temporary file that is deleted right after, never logged and never put into the agent's opening prompt. Key auth only (`BatchMode`, so it won't hang on a password prompt). The host fingerprint is recorded on first connect and a change is refused afterwards, to prevent a man-in-the-middle. Every command on the VPS goes through the same high-risk approval rules as local commands.
- **Note**: the agent can run arbitrary commands on this machine, so use a dedicated server with no sensitive data. When not configured, the two tools do not appear.

### 8.11 Security

![Security](../images/en/config-security.png)

- **High-risk command approval**: **Off** / **When commands run on this machine** (default) / **Always**; wait time; extra rules (one per line: regex # description). The built-in rules cover both bash and Windows PowerShell / cmd.
- **Prompt-injection warnings**: when challenge descriptions, tool output or platform hints contain instructions aimed at AI, the agent is reminded that it's just data.
- **Secret storage**: **Local database** (default) or **System keychain** (macOS Keychain / Windows Credential Manager / Linux Secret Service), with one-click migration.
- **Metrics**: `/metrics` (Prometheus format); you can generate a dedicated token for Prometheus scraping.

### 8.12 Records & export

![Records & export](../images/en/config-data.png)

Maximum number of activity rows / days to keep; export challenges, attempts, flags, submissions and clues (CSV that opens in Excel without garbled characters) or everything (JSON).

### 8.13 Competitions

![Competitions](../images/en/config-ws.png)

Each competition keeps its challenges, logs, stats and working directories separate. When creating one, you can copy the current competition's models, platforms, notifications and other settings; switch at any time from the top bar (stop solving first if it's running).

---

## 9. Accounts, roles and security

| Role | What it can do |
|---|---|
| Viewer | View all pages and logs; cannot change anything |
| Operator | Start / stop solving, add challenges, send hints, manual control, approve commands, generate and edit writeups |
| Admin | All of the above, plus settings, accounts and competition workspaces |

Other security measures:

- Listens only on localhost and strictly validates the requested host name (against DNS rebinding); write operations require same-origin and a token (against cross-site requests); the page can't be embedded by other sites.
- Passwords are stored salted with PBKDF2, and repeated failed logins are temporarily rejected; when an account is disabled or its password changed, open pages return to the login page automatically.
- Every write operation is recorded in the audit log.
- Agent file reads and writes are confined to the challenge's working directory and attachment directory, and can't escape through symlinks or pipes.

---

## 10. Command line

```bash
hawflag serve [--port 8899] [--host 127.0.0.1] [--allow-host HOST] [--data DIR] [--no-login]
hawflag add "name" -d "description" --files ./attachments-dir --remote host:port --category web
hawflag import-dir ./challenges-dir           # one subdirectory per challenge
hawflag import-platform <connection-name> [--skip-solved]
hawflag run                                   # solve in the terminal without the web UI (uses the web UI's settings)
hawflag status | flags | workspaces
hawflag reset-password <username>             # reset a forgotten password on the server
```

All commands accept `--data <dir>`, `--workspace <competition>` and `-v` (verbose logging).

---

## 11. FAQ

**Where do I find the setup code?**
In the output of the terminal that started the console ("首次使用：……初始化码：XXXX-XXXX"); the link on the next line (`http://127.0.0.1:8899/#setup-code=…`) fills it in automatically. For Docker deployments, use `docker compose logs hawflag`.

**What if I forget the admin password?**
Run `hawflag reset-password <username>` on the server (Docker: `docker compose exec hawflag hawflag reset-password <username> --data /data`) and enter the new password when prompted. The account is re-enabled and all existing sessions are invalidated.

**Accessing from another computer says "Host not allowed"?**
Start it with `--host 0.0.0.0 --allow-host <IP or domain you use to access it>`; for Docker deployments, also change the port mapping.

**Why is a challenge stuck at "Stuck"?**
Open the challenge details and check the summaries under **Attempts** and the **Log**. You can send a hint, switch models (bulk action **Set model**), raise the max steps per challenge, or **Reset & retry**.

**What if a tool is missing during a run? Will installing on the fly slow things down?**
When a run starts the agent gets the installed / not-installed list, so it doesn't try missing tools or install things casually. Before a competition, install what you need on the **Toolbox** page (see [5.9](#59-toolbox)); tools that aren't in the catalog can be zipped and uploaded as custom tools.

**How is cost calculated?**
Estimated from the prices entered in the **Model library** (0 if no price is set). Both solving and writeup generation count toward the total cost.

**What if a model can't connect?**
Click **Test connection** in the **Model library** to see the exact error. While a model is temporarily unavailable, challenges routed only to it back off for a while before being dispatched again, and other challenges continue as usual; if a failover pool is configured, the fallback models are used automatically.

**Can I solve with my local Claude Code / Codex?**
Yes. Under **Settings → Model library** click **Add external agent**, choose Claude Code or Codex, click **Detect local agents** to confirm it's installed, then select it under **Routing** as the default solver model or as the model for a category. Without an API key it uses the CLI's own login (for example a Claude subscription). Note that its commands are not subject to HawFlag's approval; see the security notes in [8.1](#81-model-library).

**With Docker, "Detect local agents" says not found?**
Detection runs inside the HawFlag container, which can't see CLIs installed on your machine (macOS binaries can't run in a Linux container anyway). Install and log in as described under "Using external agents in the container" in [1. Deployment](#1-deployment), or run HawFlag with local Python to use your machine's login directly.
