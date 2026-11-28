# SecOps Agents: a guide to running it on your own PC

Nov 28, 2026 · @Paul

Allow about 45 minutes the first time. Follow the steps in order, type (or paste) each command exactly as shown, and press **Enter** after each one. If anything goes wrong, look up the error in the last section: we hit every one of them while building this.

**Just want to see it working?** Open the live demo at [secops-agents-cyan.vercel.app](https://secops-agents-cyan.vercel.app/) and click **Run investigation**. It replays a real run, with nothing to install.

## Before you start

| You need | Why | How to get it |
| --- | --- | --- |
| A **Windows 10 or 11** PC you can install software on | These steps are for Windows | If it's a work PC, check you're allowed to install software |
| About **2 GB** of free disk space | Python packages and the security scanner |  |
| A **GitHub account**, invited to the repository | The code is in a private repository | Send your GitHub username to the team's developer, then accept the email invitation |
| An **OpenAI API key** (starts with `sk-`) | The AI agents use GPT-4o | platform.openai.com: API keys, Create new secret key. Add a few dollars of credit under Billing. A ChatGPT subscription does **not** include API access |
| A **home or mobile network** | Some office networks block AI services | If the app works at home but not at work, that's why |

**A word on commands.** Everything in a grey box is typed into **PowerShell**: press the Windows key, type `PowerShell`, and open **Windows PowerShell**. Never type the explanation text, only what's in the grey boxes.

## Step 1: Install Python and Node.js

**Python 3.13** (not 3.14 or 3.15: some packages don't support those yet)

1. Go to **python.org**, then **Downloads**, then **Windows**.
2. Find **Python 3.13.17** and click **Windows installer (64-bit)**. Later 3.13 releases have no Windows installer, so 3.13.17 is the one to use.
3. Run it and keep the defaults.
4. Check it worked. Open a **new** PowerShell window and type:

   ```powershell
   py -0
   ```

   You should see a line containing **3.13**. Other versions in the list are fine.

**Node.js** (for the dashboard)

1. Go to **nodejs.org**, scroll down to **"Or get a prebuilt Node.js for Windows"**, and download the **Windows Installer (.msi)** for the **LTS** version.
2. Run it and keep the defaults, **except**: on the **"Tools for Native Modules"** screen, make sure the box is **unticked**. Otherwise it installs extra tools you don't need, which can take over 30 minutes.
3. **Close every PowerShell window**, open a new one, and check:

   ```powershell
   node --version
   ```

   You should see something like `v26.13.1`.

You'll get the security scanner, Trivy, in Step 2. You don't need to install Git, Docker or anything else.

## Step 2: Get the code and the scanner

**The code**

1. Make a folder called `C:\hackathon`. A short path with no spaces avoids problems later.
2. Go to **github.com/vanityvacuum-max/secops-agents**, signed in with the account that was invited.
3. Click the green **Code** button, then **Download ZIP**.
4. Right-click the downloaded zip, choose **Extract All**, and extract it into `C:\hackathon`.
5. You'll get a folder called `secops-agents-main`. **Rename it** to `secops-agents`, so you end up with `C:\hackathon\secops-agents`.

**The scanner (Trivy)**

1. Go to **github.com/aquasecurity/trivy/releases/latest**.
2. Under **Assets**, download the file ending in **`windows-64bit.zip`**.
3. Open the zip and copy **`trivy.exe`** into `C:\hackathon\secops-agents`, next to `requirements.txt`.

Check you're in the right place. In PowerShell:

```powershell
cd C:\hackathon\secops-agents
dir
```

You should see folders called `backend`, `dashboard`, `demo`, `docs`, `evals` and `knowledge`, plus `requirements.txt` and `trivy.exe`. The `knowledge` folder holds the OWASP and NIST documents the agents look things up in, so don't delete it.

## Step 3: Set up the backend

The backend is the engine: the five AI agents. Do all of this in **one** PowerShell window, in `C:\hackathon\secops-agents`.

**1. Allow PowerShell to run the setup script.** You only ever do this once per PC:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

If it asks, type `Y` and press Enter. It may also just finish silently, which is fine.

**2. Create a private Python environment for the project:**

```powershell
py -V:3.13 -m venv .venv
```

This takes 10 to 20 seconds and normally prints nothing.

**3. Switch it on.** Note the `.\` at the start: it matters.

```powershell
.\.venv\Scripts\Activate.ps1
```

Your prompt should now start with **`(.venv)`**. Check the version:

```powershell
python --version
```

It must say **Python 3.13**. If it says anything else, stop and see the troubleshooting section.

**4. Install the packages.** This takes a few minutes:

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

It should end with **"Successfully installed"** and a long list of names.

**5. Add your OpenAI key.** Paste your real key between the quotes, keeping the quotes:

```powershell
Set-Content -Path .env -Value "OPENAI_API_KEY=sk-..." -Encoding ascii
Get-Content .env
```

The second line should show `OPENAI_API_KEY=` followed by your key. Use this command rather than Notepad: Notepad tends to save the file under the wrong name.

**Never share your `.env` file or paste your key into a chat or email.** Anyone with the key can spend your credit.

## Step 4: Set up the dashboard

The dashboard is the web page you click on. In the same PowerShell window:

```powershell
cd dashboard
npm install
cd ..
```

`npm install` takes about a minute and ends with something like **"added 110 packages"** and **"found 0 vulnerabilities"**. A notice about a newer npm version is safe to ignore.

That's the setup done. You only need Steps 1 to 4 once.

## Step 5: Run it and check it works

**First, a quick test in the terminal.** In your PowerShell window (prompt starting with `(.venv)`, in `C:\hackathon\secops-agents`):

```powershell
python -m backend.graph
```

After about 10 seconds you should see five lines, one per agent, like these:

```
[  2.2s] vuln_scanner       38 findings
[  2.2s] log_monitor        4 findings
[  3.1s] threat_intel       27 CVEs checked, 0 actively exploited, 2 attacks likely succeeded
[  8.4s] incident_response  plan written (43 lines)
[ 10.5s] policy_checker     8 of 8 controls show a gap
```

Underneath, it prints what the run cost, broken down by agent: about **5 cents** in total. It also prints a block of diagram text at the start, which you can ignore.

The **first** run takes a minute or two longer, for two one-off reasons: the scanner downloads its vulnerability database, and the app builds its knowledge index (you'll see "Building knowledge index from 8 documents..." then "Saved ... chunks"). Later runs skip both. If you see the five agent lines, the engine works.

**Then start the app.** It needs **two** PowerShell windows left open side by side.

**Window 1: the backend (engine).** In the window you've been using:

```powershell
uvicorn backend.api:app --port 8000
```

Wait for **"Uvicorn running on http://127.0.0.1:8000"**. Leave this window open and don't type in it.

**Window 2: the dashboard (web page).** Open a **new** PowerShell window:

```powershell
cd C:\hackathon\secops-agents\dashboard
npm run dev
```

Wait for **"Local: http://localhost:5173/"**. Leave this one open too.

**Window 3: your browser.** Go to **http://localhost:5173** and click **Run investigation**. The five agent boxes turn green one by one, and after about 10 seconds the results appear: the summary tiles, the two red "likely compromised" cards, the response plan, the findings table and the NIST controls.

Scroll down to see the rest: the response plan ends with a **References** list of the OWASP guidance it used, and the last table shows the **cost of this run**.

That's it: it's working on your PC.

## Optional: check the AI's quality (evals)

This runs the whole investigation three times and marks each run against 8 checks, such as "did it spot the prompt injection instead of obeying it?" and "does the plan use the correct upgrade versions?". It takes about 2 minutes and costs about **15 cents**. Close Window 1 first, or use a third PowerShell window with the environment switched on:

```powershell
cd C:\hackathon\secops-agents
.\.venv\Scripts\Activate.ps1
python -m evals.run_evals --runs 3
```

It should finish with **"Overall pass rate: 100%"** and every check showing **3/3 PASS**. The results are also saved to `evals\results.md`.

You don't have to run this to use the app. The same checks can be run on GitHub instead: **Actions**, then **Security**, then **Run workflow**, with "Also run the full evals" ticked.

## Stopping it, and starting it again next time

**To stop:** click into each PowerShell window and press **Ctrl+C**, or just close the windows.

**To start again another day,** there's no need to repeat the setup. Open two PowerShell windows:

**Window 1:**

```powershell
cd C:\hackathon\secops-agents
.\.venv\Scripts\Activate.ps1
uvicorn backend.api:app --port 8000
```

**Window 2:**

```powershell
cd C:\hackathon\secops-agents\dashboard
npm run dev
```

Then open **http://localhost:5173** in your browser.

## If something goes wrong

Find the message you're seeing in the first column. Every one of these happened while we built the app.

| You see | What it means | Fix |
| --- | --- | --- |
| `python --version` shows **2.7** (or anything but 3.13), or the prompt doesn't start with `(.venv)` | The project's environment isn't switched on | Run `.\.venv\Scripts\Activate.ps1` |
| "The module '.venv' could not be loaded" | The `.\` is missing from the start | Type `.\.venv\Scripts\Activate.ps1` exactly |
| "running scripts is disabled on this system" | Windows blocks scripts by default | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then activate again |
| "No suitable Python runtime found" | Python 3.13 isn't installed properly | Reinstall 3.13.17 from python.org (or run `py install 3.13`), then check `py -0` |
| "Failed building wheel", "Microsoft Visual C++ 14.0 or greater is required", or a mention of Rust | The environment was made with a Python that's too new | Run `deactivate`, then `Remove-Item .venv -Recurse -Force`, then redo Step 3 with `py -V:3.13` |
| "No module named 'langgraph'" (or any other package) | The environment isn't switched on | Run `.\.venv\Scripts\Activate.ps1` and try again |
| "'node' is not recognized" | PowerShell was opened before Node.js was installed | Close all PowerShell windows and open a new one. Still failing? Run `$env:Path += ";C:\Program Files\nodejs"` |
| "Error code: 401 - Incorrect API key" | The key in `.env` is wrong or incomplete. Real keys start with `sk-` | Create a new key at platform.openai.com and redo Step 3, part 5 |
| "Connection error" or "connection was forcibly closed by the remote host" | Your network blocks OpenAI. Common on office networks | Use your home network or your phone's hotspot |
| "only one usage of each socket address" (WinError 10048) | The app is already running in another window | Use the one that's running: open http://localhost:8000/docs to check. Or close the other window and try again |
| The dashboard says "Can't reach the API" | Window 1 isn't running | Start it again with the Window 1 commands |
| Very few findings, and no CVEs | `trivy.exe` isn't in the project folder | Redo the scanner part of Step 2 |
| `Get-Content .env` shows the wrong thing, or nothing | Notepad saved the file under another name, e.g. `.env.txt` | Write it with the `Set-Content` command in Step 3 |

**Still stuck?** Copy the whole error message, from the first red line to the last, and send it to the team's developer. A screenshot of the PowerShell window helps too.
