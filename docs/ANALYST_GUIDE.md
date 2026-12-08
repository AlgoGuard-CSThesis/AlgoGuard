# AlgoGuard analyst guide

This guide is for people who use AlgoGuard to watch network traffic on their own Windows
computer. It covers installing, signing in, monitoring, what happens to your records, and what
to do when something goes wrong. You never train models and you never need a secret key: your
administrator gives you an account and two public settings, and the maintainer publishes the
model.

AlgoGuard watches traffic and classifies each connection ("flow") as Normal or Attack. It never
blocks traffic by itself: from release 0.8 it blocks an address in Windows Firewall only when you
press **Block** (section 8). It never stores the contents of packets, only facts about each flow
such as its addresses, ports, sizes and timing. **Capture only on networks you are allowed to
monitor.**

## 1. What you need

- Windows 10 or 11, 64-bit, with an internet connection.
- **Python 3.14 (64-bit), version 3.14.6 or later.** The model was made with 3.14.6 and loads on
  any later 3.14 release, but not on 3.13 or 3.15. You don't need to install it yourself: if
  there is none, `ALGOGUARD.cmd` installs Python 3.14.10 for you (section 2). To install it by
  hand instead, use the "Windows installer (64-bit)" from
  <https://www.python.org/downloads/release/python-31410/> with the default options.
- **Npcap**, only if you want to capture live traffic. The AlgoGuard window's **Install Npcap**
  button gets it for you (section 2). Replaying recorded files and samples works without it.
- From your administrator: your **e-mail address and password**, the project **URL** (starts
  with `https://`) and the **publishable key** (starts with `sb_publishable_`). The URL and key
  are public values; they are not passwords.

## 2. Install (once per computer)

1. Download AlgoGuard from <https://github.com/AlgoGuard-CSThesis/AlgoGuard>: press the green
   **Code** button, then **Download ZIP**. Unzip it to a folder you own, for example
   `C:\AlgoGuard`: right-click the zip file and choose **Extract All...**. Do not run it from a
   USB stick or a network drive, nor from inside the zip: opened there, `ALGOGUARD.cmd` only says
   to extract the zip first. The zip holds one folder named `AlgoGuard-main`; the files named
   below are inside it. (It is the whole project, with the maintainer's tools and test records
   too; AlgoGuard uses only its own files.)
2. Double-click **`ALGOGUARD.cmd`**. If the computer has a Python it can use (3.14.6 or a later
   3.14), the AlgoGuard window opens at once. If there is no Python 3.14, it asks
   `Install Python 3.14.10 and set up AlgoGuard now? [Y/N]`. Press **Y**:
   - it downloads the official installer from python.org (about 32 MB);
   - it checks that the file is exactly the one python.org publishes, and deletes it otherwise;
   - it installs Python for your Windows account only, with a progress bar, and never changes a
     Python already on the computer. If Windows asks you to allow the installer, allow it (on an
     account without administrator rights, an administrator approves it).

   If the computer has an older Python 3.14 (3.14.0 to 3.14.5), it asks
   `Download Python 3.14.10 and open its installer now? [Y/N]` instead. Press **Y**: it downloads
   and checks the same installer and opens it. Press **Upgrade Now** (or **Install Now**) there,
   and close the installer when it says that setup was successful.

   Press **N** to install Python yourself instead: the download page opens.
3. The AlgoGuard window opens and, the first time, offers to **set up** AlgoGuard (right after
   installing Python it starts by itself). Setting up installs AlgoGuard's Python packages into
   the `venv` folder: 2 to 10 minutes, depending on the connection, with the progress in the
   window.
4. The **Settings** form opens by itself. Enter the project **URL** and the **publishable key**
   and press **Save**. Never enter a password, a secret key (`sb_secret_...`) or a service key;
   the window refuses a secret key. When the settings are right, AlgoGuard starts and your
   browser opens the sign-in page (section 3).
5. For live capture, press **Install Npcap** (shown while Npcap is missing). The window
   downloads Npcap 1.88 from npcap.com, checks it, and opens Npcap's own installer. Windows asks
   for administrator rights; keep Npcap's default options and follow its steps. The Npcap line
   turns green when it is done.

The window's five lines show what is ready: Python, Packages, Settings, Npcap and AlgoGuard. Its
buttons do each step again whenever you need to: **Set up**, **Settings...**, **Start**,
**Stop**, **Open AlgoGuard**.

**The AlgoGuard shortcut (from release 0.11.2).** The first time the window opens, it puts an
**AlgoGuard** shortcut with the AlgoGuard logo on your Desktop and in the AlgoGuard folder.
From then on, double-click that shortcut instead of `ALGOGUARD.cmd` (Windows shows the same
icon on every `.cmd` file, so the file itself cannot carry the logo). If you delete the Desktop
shortcut, it is not put back; press **Set up** to have it made again. If the Desktop already has
an AlgoGuard shortcut for another AlgoGuard folder, that one is left as it is; if that folder has
been deleted, the shortcut is replaced with one for this folder.

**Doing it by hand instead:** double-click **`SETUP_ALGOGUARD.cmd`**. It installs the packages,
creates the settings file `.env` and opens it in Notepad, where the same two values go:

```ini
NEXT_PUBLIC_SUPABASE_URL=https://<your project>.supabase.co
NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=sb_publishable_<your key>
```

Save and close Notepad; setup says **Settings OK** when the file is right.

Setup never trains a model and never creates a database. You can run it again at any time, for
example after an update.

## 3. Start AlgoGuard and sign in

1. In the AlgoGuard window, press **Start**. When AlgoGuard is ready, your browser opens at
   `http://127.0.0.1:5000`; **Open AlgoGuard** opens it again. If the page does not appear (a
   Windows account whose browser has never been set up may open nothing), open your browser
   yourself and go to that address; the window shows it too. AlgoGuard is only reachable from
   this computer. The first prediction or capture after each start takes a few seconds longer
   while the model loads.
2. Npcap installed with its default options lets AlgoGuard capture without administrator rights.
   If the Live Monitor lists live capture as unavailable, press **Stop**, then **Restart as
   administrator**, and start again.
3. Sign in with your e-mail address and password.

By hand: **`START_ALGOGUARD.cmd`** starts AlgoGuard in its own window (right-click, **Run as
administrator**, for live capture); wait for `Running on http://127.0.0.1:5000` and open that
address.

Keep the AlgoGuard window open while you work; **Stop**, or closing the window, stops AlgoGuard. **Every start needs an online
sign-in.** AlgoGuard does not keep you signed in across restarts, and it cannot sign in while
the internet is down.

While you are signed in, AlgoGuard renews your sign-in in the background, including after the
computer wakes from sleep. If it cannot (your account was deactivated, or the cloud refused
it), you are asked to sign in again. Records waiting to upload are kept.

## 4. First sign-in: get this computer approved

The first time you sign in on a computer, AlgoGuard registers it as an **installation** (also
called a node) and asks for approval. Until an administrator approves it, the Dashboard shows
**Awaiting approval** and monitoring and uploads are refused.

1. Open the **Dashboard** and copy the **installation ID** (a long code such as
   `d535e2fd-...`).
2. Send it to your administrator. They approve your account on that installation on the
   **Nodes** page.
3. Reload the Dashboard. It shows **Node approved**; no restart is needed. Records you saved
   before approval start uploading within a minute.

The installation's identity is stored in the `.algoguard` folder inside AlgoGuard. Do not copy,
move, rename or share that folder: a different folder is a different installation that needs
approval again, and records waiting in it would stay behind.

## 5. Monitor traffic

Open **Live Monitor**, choose a source and how much to save, and press **Start Monitoring**.

| Source | What it does |
|---|---|
| **Sample replay (labelled flows)** | Replays one of the bundled UNSW-NB15 samples (5,000, 10,000 or 20,000 flows). Each row keeps its true label, so the feed shows whether each verdict was right. Good for demonstrations. |
| **Recorded packets (PCAP)** | Replays a `.pcap`, `.pcapng` or `.cap` file that you put in the `captures` folder. Packets are grouped into flows exactly as in live capture. There is no true label, so **Actual** shows a dash. |
| **Live interface capture** | Watches the network card you select, in real time. **Default interface** is the card that carries this computer's internet connection, named in the list. Needs Npcap (and, if Npcap was installed for administrators only, AlgoGuard started as administrator). A flow is classified when its connection closes, after 15 seconds of silence, or every 120 seconds for long connections, so the first rows appear a few seconds after Start. Only IPv4 TCP and UDP traffic is watched: IPv6 traffic and pings are not. |

Replay speed and order apply to the two replay sources only. **Pause**, **Resume** and **Stop**
control the session; reloading the page reconnects to a session that is still running. Only
one session runs at a time. AlgoGuard leaves its own connections (the browser page and its
uploads to the cloud) out of live capture.

From release 0.8 each feed row also says **which way** the flow went, seen from this computer
(section 8), and shows your name for the other side if you gave it one. The sample files carry
no addresses, so a sample replay plays a small made-up network: every flow goes to a simulated
PC (192.168.50.10) from one of twelve made-up devices, eight on its network (192.168.50.20 to
.27) and four outside (203.0.113.x, a range no real device uses). Which device sends a row is
chosen at random, never from its label. AlgoGuard never blocks these addresses.

**How much is saved:**

- **Session only**: nothing is stored; you only see the feed.
- **Save attacks** (default): every flow classified as Attack is stored with an alert.
- **Save every flow**: every classification is stored.

A session stores at most **300 records**. After that, classification carries on but further
rows are shown as **Not stored**.

**Manual Prediction** (the **Predict** page) classifies one flow you type in. The form opens
with a valid example; change a value and press **Run Prediction**. The result shows the
record's status at that moment, usually **Pending upload**, and does not refresh by itself; the
Dashboard's upload counters and the Alerts page show when it is **Synced**, normally within
seconds.

To try a row from a CSV file (release 0.11), copy it, with the header line above it if you can,
paste it into **Paste a CSV row** above the fields and press **Fill the fields**. A row of the
sample `algoguard_*.csv` files or of UNSW-NB15 also works on its own, and rows copied from Excel
work too. The note beside the button says how many fields were filled and, when the file says
it, whether the row is Normal or an attack, so you can compare that with AlgoGuard's verdict.
Then press **Run Prediction**.

## 6. Where your records are

Every stored record first goes into a queue on this computer and is then uploaded to the cloud
in the background, so a slow or broken connection never stops classification. Each feed row,
and each manual prediction, shows where its record is:

| Shown as | Meaning |
|---|---|
| **Session** | Classified only; not selected for storage. |
| **Memory** | Not yet saved anywhere. Becomes Pending within moments. |
| **Pending** | Saved on this computer, waiting to upload. Survives a restart. |
| **Synced** | Stored in the cloud. Only Synced means the cloud has it. |
| **Not stored** | Never saved: the session reached 300 records, or this computer's queue or disk was full. |
| **Rejected** | The cloud refused it (for example invalid values). Kept on this computer for export. |

The Dashboard's **Node and Synchronization** panel shows the totals and the **Upload status**:
*Active* (uploading normally), *Retrying* (the cloud is unreachable; it keeps trying),
*Waiting for login* or *Blocked* (see Troubleshooting).

**When the internet is down:** a monitoring session that is already running keeps classifying,
and its stored records wait as **Pending**. They upload by themselves once the connection is
back, but only while the same account is signed in on this computer: records are never uploaded
under another person's account. Starting a new session, a manual prediction, signing in and the
pages that read from the cloud (Dashboard figures, Alerts, Reports, Logs) need the connection
and show **The cloud is unavailable** until it returns.

**Limits on this computer:**

- Pending records that cannot be uploaded within **7 days** expire. The Dashboard then counts
  them as Rejected (expired).
- The queue holds a limited amount (about 50 MB of records). If it fills, new records are
  **Not stored** until uploads free space, and the Dashboard says why.
- **Export pending records** on the Dashboard downloads everything still on this computer
  (pending and rejected) as a file you can give your administrator.
- The Dashboard's **Synced** figure counts this computer's recent uploads (up to the last
  10,000). Everything ever uploaded remains in the cloud.

Logging out stops a running session. Records already queued stay on this computer and upload
after you next sign in.

## 7. Reading verdicts and attack scores

Each verdict shows its **confidence** (how sure the model is of *that* verdict) and the model's
**attack score** (50% is the line at which it calls a flow an attack), as a band and a
percentage.

| Band | Attack score |
|---|---|
| Low | below 50% |
| Medium | 50% to under 70% |
| High | 70% to under 90% |
| Very high | 90% and above |

A confident Normal verdict has a **Low** attack score. Read scores with these limits in mind:

- **A score is not a measure of harm or impact.** No band means "critical".
- **It is not a guaranteed likelihood.** On data the model had never seen, about 1 in 12 flows
  scored Low were in fact attacks.
- **Live traffic.** On ordinary browsing on the computer whose traffic the model was trained
  with, 4.1–4.4% of normal flows were labelled Attack. Other computers and networks may see more.
  Detection of real attacks in live traffic has not been tested. Treat live verdicts as leads to
  check, not as proof.
- **Sample replay accuracy is not a measured accuracy.** The bundled samples come from the
  model's training data.
- **Measured on data it had never seen** (32,610 UNSW-NB15 flows), the model (training run 13)
  caught 92.8% of attacks and wrongly flagged 6.9% of normal flows; accuracy 92.9%. It catches
  76% of one attack type, Fuzzers. How this was measured, and what "anomaly" and "Attack" mean
  here, is explained in `docs/MODEL_TRAINING.md`.

Alerts recorded before scores existed show **Not scored** with their old severity label.

### Attack types and what to do (release 0.7)

From release 0.7 a second model names the **type** of each flow called Attack, in the Live
Monitor's Type column, on Manual Prediction, on Alerts and in reports. It is one of the nine
UNSW-NB15 attack types with how likely it is (for example "Reconnaissance · 88%"), or **Type
unclear** when no type is likely enough, shown with its two closest guesses (for example "DoS
41% or Exploits 38%"). From release 0.8.4 the Live Monitor and Manual Prediction also list all
nine types with the model's estimate for each: open **All 9 types** under an attack in the feed,
or see **Type estimates** under a manual prediction. These are the model's estimates, not
certainties, and they stay on your computer (the cloud keeps the two closest). Normal flows have
no type, and alerts recorded before 0.7 show a dash.

The types it names well are the common ones: Fuzzers, Reconnaissance, Exploits and Generic.
DoS, Analysis and Backdoor flows usually look exactly like other types in the data, and
Shellcode and Worms are too rare to learn, so these mostly show as Type unclear. Read a type
with the same care as a verdict: false alarms get a type too (on ordinary browsing most often
Exploits), and types have not been tested on real attacks in live traffic.

Each alert has a **What to do** guide, by level:

| Level | Types | What it says |
|---|---|---|
| 1. Block the address | Reconnaissance, Analysis, Fuzzers, DoS, Generic | Block the outside address; watch for it again |
| 2. Block, then check this PC | Exploits, Shellcode, and every Type unclear | Block the address, install updates, run a full scan, look for unknown programs or accounts |
| 3. Isolate this PC | Backdoor, Worms | Disconnect the PC, tell your administrator, scan it, change passwords from another device |

- **AlgoGuard never blocks anything by itself.** From release 0.8 the guide of a live alert on
  this computer has a **Block** button for the other side of the flow (section 8), with the
  Windows Firewall command it runs underneath. Alerts recorded before 0.8 keep the 0.7 guide: when
  the flow has exactly one public address it shows the command, which you run yourself in
  PowerShell opened as administrator. Nothing is offered for the sample replay's made-up
  addresses, for manual entries, for the cloud project's own addresses, or for addresses Block
  refuses (this PC, your router and DNS servers).
- **Check for a false alarm first.** About 4 in 100 normal browsing flows are flagged. If the
  address is a site you were using, mark the alert Resolved instead of blocking.
- **Record what you did** with the alert's status: Acknowledged while you work on it, Resolved
  when it is handled.

If the active model has no attack types, the Live Monitor and Manual Prediction say so, and
everything else works as before.

### Port scans (release 0.9)

A port scan is one device knocking on many doors (ports) of another to see which are open,
usually the first step of an attack. Each knock looks harmless on its own, so the model, which
judges one flow at a time, misses most of them. From release 0.9 AlgoGuard also counts: when one
device tries **20 or more ports** of another within **60 seconds**, those flows are Attacks of
type **Reconnaissance (port scan)**, with a **Medium** alert such as "Port scan: 192.168.1.206
tried 25 ports of 192.168.1.217 within 60 s". There is no percentage next to the type, because
the count is a fact, not an estimate; the attack score still shows what the model itself thought
of each flow.

Ordinary use does not come close: in our tests a device used at most 3 ports of another in a
minute. If you see a port-scan alert, find the device with that address (your router's list of
connected devices helps) and follow the Reconnaissance advice above. A scanning app on your own
phone (such as Fing) counts too.

### Home network chatter (release 0.10)

Devices on a home network keep announcing themselves and asking for each other: a printer or TV
sends a message to every device ("broadcast") or to a group ("multicast", such as mDNS and SSDP),
and this computer asks the router to look up website names (DNS). This is normal, but the model
sometimes flags it: in our tests about a quarter of the false alarms, and once 239 of 300 alerts
from a single chatty device.

From release 0.10 AlgoGuard still records these alerts, but marks them: severity **Low** and a
description such as "Home network chatter: 192.168.1.217 to 192.168.1.1:53, DNS to a device on
your network (AlgoGuard's chatter rule)." The Live Monitor shows **Home network chatter** under
the score; point at it to see why. Grouped by address, the Alerts page shows these after the other
alerts, folded into one row ("Home network chatter: 12 alerts from 3 addresses"); click it to open
them and review them with their own buttons. Nothing is hidden, and a port scan always stays a port
scan. Look at the other alerts first. The folded row needs the cloud's 0.10 update; until your
administrator applies it, the Alerts page looks as it did in 0.9.

## 8. Who is connecting (release 0.8)

Release 0.8 answers three questions: who is connecting to this computer, what have they done, and
how do I shut them out. Its pages need the cloud's 0.8 update; until your administrator applies
it, they say so and AlgoGuard works as 0.7 did.

**Which way.** Every flow is seen from this computer:

| Shown as | Meaning |
|---|---|
| **Incoming** | Another device started it towards this computer, or sent it to every device on the network. |
| **Outgoing** | This computer started it, for example opening a website. |
| **Between other devices** | Two other devices; rare on home and office networks. |

A connection keeps the direction of whoever started it, even when it goes quiet and the other
side speaks first afterwards. For a connection that was already open when live capture began,
AlgoGuard tells from the port numbers: a website answers from a well-known port such as 443 to a
temporary port on this computer (from release 0.8.1).

The other side is either on **your network** (a private address such as 192.168.1.40) or on
**the internet**. Most home and office routers refuse connections from the internet that nobody
asked for, so most incoming connections come from devices on your own network: a laptop on the
Wi-Fi probing this computer shows as *Incoming · your network*.

**Alerts open on Incoming.** Normal browsing is outgoing, and it is where most false alarms come
from: on four recordings of this team's own browsing (about ten minutes), 119 alerts were raised,
all false alarms, and only 4 were incoming. (Release 0.8.0 showed 12 there: it counted a website
that spoke first after a quiet spell as connecting in.) **Outgoing** is one click away and still
matters: an infected computer talking to a bad server shows up there. **All** includes alerts
recorded before 0.8 and Manual Prediction results, which have no direction.

**Grouped by address.** By default the Alerts page shows one row per address and direction: its
alerts belong together until it is quiet for more than ten minutes. A row shows when it started
and ended, how many alerts are open, their types and the ports it touched; 20 or more ports is
what a port scan looks like. **Acknowledge all** or **Resolve all** reviews the whole group at once,
**Show alerts** lists them one by one (the **Each alert** view, which also filters by an address).

**Addresses.** The **Addresses** page lists every address that connected to this computer, or that
it connected to, over the last 24 hours, 7 or 30 days: connections in and out, attacks, open
alerts, types, ports touched, first and last seen, most attacks first. Open an address to see all
of this, its recent alerts, and to:

- **Name it** ("Router", "Printer", "Reception PC") and mark it **trusted** if you know the device.
  Names are kept on this computer only, because addresses on your network only mean something
  there. A trusted mark never hides an alert: a known device can still be infected, and its
  alerts say so.
- **Block it** on this computer.

**Block.** Block adds two Windows Firewall rules (inbound and outbound) named "AlgoGuard block"
and the address. AlgoGuard never blocks by itself: each block is a person pressing Block, and
Windows asks for administrator permission first (unless AlgoGuard already runs as
administrator; from release 0.8.2 the question before a Block or Unblock only mentions Windows'
permission when Windows will ask). Block refuses, with the reason: this computer's own addresses; your router
(the default gateway) and DNS servers, because blocking them would cut this computer off; the
cloud project, because AlgoGuard would stop working; broadcast and multicast addresses; the
sample replay's made-up addresses; and any address not seen in live capture. An outgoing alert's
Block warns that it is probably a site you were using. The **Blocked** page lists every block
with when and by whom, and **Unblock** removes it. Blocks stay until you unblock them, even if
AlgoGuard is removed (section 11).

## 9. Other pages

From release 0.8 the menu is on the left, grouped by task: **Overview** (Dashboard), **Watch**
(Live Monitor, Predict), **Investigate** (Alerts, Addresses, Logs), **Respond** (Blocked),
**Cloud** (Reports, Nodes, and Computers for administrators) and **Admin** (Retention, Accounts).
On a narrow window it opens from the menu button at the top.

From release 0.8.2 a green message at the top of a page (something worked) fades after eight
seconds, and stays while the mouse is on it or the keyboard is in it. Yellow and red messages
(something did not work) stay until you close them.

- **Alerts**: every attack verdict that was stored, with its score and addresses, grouped by
  address and opened on Incoming (section 8). Mark alerts Acknowledged or Resolved, or reopen
  them, one by one or a whole group at once; every change is logged. Alerts from another computer
  are **View only**: review them on the computer that recorded them.
- **Reports**: select alerts on the Alerts page (up to 250) to create a report; open it later
  on the Reports page.
- **Logs**: what AlgoGuard and its users did, newest first, with filters.
- **Nodes**: your installations and their approval.

Administrators also see:

- **Accounts**: create Analyst and Administrator accounts, change roles, deactivate accounts.
  New passwords need 12–128 characters with upper- and lower-case letters, a digit and a symbol.
- **Nodes**: approve, revoke or restore an account's access to an installation. Match requests
  by both the person and the installation ID, never by computer name alone.
- **Computers**: what each installation last reported (AlgoGuard version, model, capture state,
  and records waiting, not stored or rejected). A computer is **Stale** when nothing has arrived
  for 3 minutes; it reports only while someone is signed in to it. Administrators can see but
  not control captures.
- **Retention**: preview, then remove old records in audited batches. The suggested limits are
  30 days for flows, alerts and logs and 90 days for reports. Nothing is removed until an
  administrator runs a cleanup.

## 10. Troubleshooting

| What you see | What to do |
|---|---|
| `AlgoGuard is still inside its zip file, or some of its files are missing` | You opened `ALGOGUARD.cmd` inside the zip. Close the window, right-click the zip file, choose **Extract All...**, then double-click `ALGOGUARD.cmd` in the extracted `AlgoGuard` folder. If the folder was already extracted, extract the zip again: a file is missing. |
| `AlgoGuard cannot start. This installation is not set up yet.` | Double-click `ALGOGUARD.cmd`, press **Set up**, then **Settings**, and enter the two values. |
| `Settings problem: ...` | Press **Settings** in the AlgoGuard window and correct the value; the message names it. Common causes: the URL is not `https://`, or the key is not a `sb_publishable_` key. A wrong `ALGOGUARD_HOST` (it must be `127.0.0.1`) is fixed in the `.env` file itself. |
| `AlgoGuard needs Python 3.14.6 or a later 3.14` or `Models need Python 3.14.6 or a later 3.14` | Delete the `venv` folder, then double-click `ALGOGUARD.cmd`: it offers to install Python 3.14.10 if no usable Python is found, and the window sets AlgoGuard up again (or run `SETUP_ALGOGUARD.cmd`). |
| `This computer has Python 3.14.x, which AlgoGuard cannot use` | That Python 3.14 is older than 3.14.6, or was installed without Tcl/Tk. Press **Y**: `ALGOGUARD.cmd` downloads and checks Python 3.14.10 and opens its installer. Press **Upgrade Now** (or **Install Now**; if it shows **Modify**, press it and keep "tcl/tk and IDLE" ticked), then double-click `ALGOGUARD.cmd` again if the window does not open by itself. |
| `The downloaded file is not the one python.org publishes` | The download was damaged or replaced on the way, so it was deleted and nothing was installed. Try again later, or install Python by hand (section 1). |
| `This installation's Python packages differ from the model's` | Press **Set up** in the AlgoGuard window again (or run `SETUP_ALGOGUARD.cmd`). |
| Sign-in says the e-mail or password was not accepted | Check them, then check that Windows' clock is right: in an administrator Command Prompt run `w32tm /resync`. A clock more than 10 seconds off makes every sign-in fail. AlgoGuard has no page for changing or resetting a password: if you forgot yours, ask your administrator, and the maintainer sets a new one for you. |
| `The cloud is unavailable.` | Check the internet connection. Records wait as Pending and upload later. |
| `Your account or this installation needs administrator approval.` | Give your administrator the installation ID from the Dashboard (section 4). If you were approved before, your access may have been revoked. |
| **Model not available**: `No model is published for this project yet.` | Tell your administrator; the maintainer publishes models. |
| `Model download failed.` | Check the internet connection and reload the page. |
| `The model copy saved on this computer is corrupt.` | Close AlgoGuard, delete the folder named in the message, and start again; the model downloads afresh. |
| `The published model does not match this version of AlgoGuard.` | Download the current AlgoGuard from GitHub and update (section 11). |
| `The published model file is unavailable.` or another model message ending "tell your administrator" | Tell your administrator; this is fixed in the cloud, not on your computer. |
| Live capture is listed as unavailable | Install Npcap with the window's **Install Npcap** button (the message says if it is missing), then press **Stop** and **Start**. Or press **Stop**, then **Restart as administrator** in the AlgoGuard window and start again, then reload the Live Monitor. |
| A live session shows no rows | Pick the network card that carries your traffic. Rows appear when flows end, not on their first packet. |
| Live Monitor's **Upload status** is empty | Nothing has been stored since this start; it fills in after the first stored record. |
| Upload status **Blocked** | Uploads were refused: this installation is not approved for you, or your access was revoked. Once the administrator approves or restores it, uploads resume by themselves within a minute; **Retry uploads** on the Dashboard resumes them at once. |
| Rows shown as **Not stored** | Expected after 300 records in a session. Otherwise the Dashboard names the cause: a full queue (wait for uploads) or a disk problem (free disk space; saving resumes by itself). |
| Records shown as **Rejected** | Use **Export pending records** and give the file to your administrator. |
| Older records have disappeared from Alerts or Logs | An administrator may have run a retention cleanup (section 9). |
| Alerts or Addresses say they need the cloud's 0.8 update | Your administrator has not applied it yet. Until then the Alerts page lists every alert as in 0.7. |
| The Incoming tab is empty but alerts exist | They are outgoing, or were recorded before 0.8: look under **Outgoing** or **All**. |
| Pressing **Block** opens a Windows question | Expected: changing the firewall needs administrator rights. Press **Yes** (or enter an administrator's password). |
| `Windows did not get permission, so nothing was blocked` | Someone pressed **No**, or the question timed out. Press Block again. |
| `AlgoGuard did not block ...` | The message gives the reason: the address is this computer, your router or a DNS server, the cloud, a made-up replay address, or was never seen in live capture. |
| The browser did not open AlgoGuard after **Start** | Open your browser yourself and go to `http://127.0.0.1:5000`; the window's AlgoGuard line shows the address. A Windows account whose browser has never been used may open nothing until the browser is set up once. |
| `Address already in use` / port 5000 busy | Another AlgoGuard is already running; close it. Or set `ALGOGUARD_PORT=5001` in `.env` and open `http://127.0.0.1:5001`. |
| Updates says `Not checked: no answer from GitHub` | The computer is offline, or GitHub did not answer. AlgoGuard works as before; close and open the window later to check again. |
| Updates says `Not checked: GitHub is busy` | GitHub limits how often one internet address may ask. The window asks again the next time it opens; wait an hour. |
| Updates says `This copy is an AlgoGuard package` | This folder came from a zip handed out before AlgoGuard moved to GitHub. Download AlgoGuard from GitHub once (section 11); updates then come through the window. |
| `Close AlgoGuard first, then press Update.` | AlgoGuard is running from another window or from `START_ALGOGUARD.cmd`. Close it, then press **Update**. |
| An update says nothing was changed, or that the previous version was put back | The download failed a check, a file was in use, or the packages could not be installed. Check the internet connection and press **Update** again. |
| `The last update did not finish, so AlgoGuard was put back to ...` | The computer stopped during an update and the previous files were restored. If the message also says so, press **Set up** first; then press **Update** again. |
| `This update needs Python ... or later` | Download AlgoGuard from GitHub once (section 11): its `ALGOGUARD.cmd` installs the Python it needs. Nothing was changed. |

## 11. Updating and removing AlgoGuard

**Update (from release 0.11):** each time the AlgoGuard window opens, its **Updates** line says
whether GitHub has a newer AlgoGuard. When it says "... available (you have ...): press Update",
press **Update** and answer **Yes**. The window stops AlgoGuard, downloads only the files that
changed, checks each one, swaps them in and reopens; if AlgoGuard was running it starts again.
It takes a few minutes when AlgoGuard's Python packages change too. Your settings, the
`.algoguard` folder, records waiting to upload and the Python environment are kept, so the
computer stays approved. A copy of the replaced files stays in the `backups` folder until the
next update.

**Update from 0.10 or older** (the window has no Updates line): close AlgoGuard and download the
current version from GitHub (**Code**, then **Download ZIP**, as in section 2). Unzip it
somewhere new, then copy everything inside its `AlgoGuard-main` folder into your AlgoGuard
folder (replace files when asked). Double-click `ALGOGUARD.cmd` and press **Set up** again (or
run `SETUP_ALGOGUARD.cmd`). Your settings, the `.algoguard` folder and any records waiting to
upload are kept, so the computer stays approved. After that, updates come through the window.
Installing into a new folder instead counts as a new computer: you enter the two settings again
and your administrator approves it again.

**Remove:** first make sure the Dashboard shows nothing pending, or use **Export pending
records**, and unblock anything on the **Blocked** page you no longer want blocked: blocks are
Windows Firewall rules and stay after AlgoGuard is deleted (they can also be removed in Windows
Defender Firewall, group "AlgoGuard"). Then close AlgoGuard, delete its folder and the
**AlgoGuard** shortcut on your Desktop. Ask your administrator to revoke the installation on the
Nodes page.

## About the sample data

The bundled samples are drawn from the UNSW-NB15 dataset by UNSW Canberra
(<https://research.unsw.edu.au/projects/unsw-nb15-dataset>). Academic work using them should
cite the dataset publications listed there.
