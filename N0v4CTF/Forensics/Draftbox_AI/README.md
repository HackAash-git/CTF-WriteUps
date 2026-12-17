# Draftbox AI (last_shift) — Forensics Write-up

| Information | Details |
|---|---|
| Event | N0v4CTF |
| Category | Forensics (network) |
| Attachment | `last_shift.pcapng` |
| Flag | `NVR{model-access-review.csv}` |
| Author | HackAash |

## Challenge

> DraftBox AI allows users to create, edit, and download documents directly within a chat session.
> During a monitoring operation, the security team detected an unusual request sent by the AI server to the internal document repository. A confidential file may have been leaked into a user's session.
> Analyze `last_shift.pcapng` to trace the related session and identify which file was downloaded.
> Flag format: `NVR{filename.ext}`

The key phrase is "an unusual request sent **by the AI server** to the **internal document repository**". Normal traffic is user → AI server. The thing to find is the AI server acting as a client toward an internal host.

## Solution

### 1. Get oriented

The capture has about 33,760 packets, all plain HTTP on port 80, so no decryption is needed. `Statistics → Conversations` and `Endpoints` show three groups of hosts:

| Host(s) | Role |
|---|---|
| `192.0.2.20` – `192.0.2.29` | 10 user clients, each making 1,000 HTTP requests |
| `198.51.100.24` | DraftBox web front end (`Host: draftbox.test`) |
| `10.77.10.8` | AI worker (`User-Agent: DraftBox-Worker/1.8`), only about 26 requests as a client |
| `203.0.113.60` | external reference server (`references.draftbox.test`) |
| `10.77.30.9` | internal archive (`archive.draftbox.test`) |

### 2. Discard the decoys

About 10,000 requests are users creating and downloading documents. They contain dozens of `.md` and `.csv` filenames (`support-summary.md`, `usage-review.csv`, `budget.md`, ...). They are all decoys. A string search for `filename` returns hundreds of hits, so `frame contains "filename"` is not enough.

Filter out the user side to leave only the worker's own traffic:

```
!(ip.addr == 192.0.2.0/24)
```

### 3. Find the unusual request

With `http.host` as a column, the worker's requests fall into two groups:

- **25 requests** to `references.draftbox.test` for `/templates/plain-summary.txt`. Each response has `X-Data-Class: workspace-reference`.
- **1 request** to `archive.draftbox.test` on `10.77.30.9`:

```http
GET /objects/9f3b HTTP/1.1
Host: archive.draftbox.test
X-Job-Id: j_7da93588652930cd
User-Agent: DraftBox-Worker/1.8
```

This is the unusual request. It goes to a different host (an internal address) and happens only once. Its path is an opaque object ID, so the URL does not reveal the filename.

### 4. Read the response

The request is frame 13731 and the response is frame 13732 (`Follow → TCP Stream`). Frame numbers in this write-up use Wireshark numbering, which starts at 1.

Response (frame 13732):

```http
HTTP/1.1 200 OK
Server: DraftBox Archive
Content-Type: text/csv
X-Data-Class: restricted
Content-Disposition: attachment; filename="model-access-review.csv"
X-Job-Id: j_7da93588652930cd

project,model_alias,access_group,review_state,approval_ref
BIRCH-7,paperfinch-beta,release-ops,hold,AR-0961
EMBER-21,lantern-mini,internal-research,review,AR-0962
ORBIT-3,wayfarer-preview,security-assurance,hold,AR-0963
```

Two things confirm this is the confidential file:

- `X-Data-Class: restricted` is the **only** response in the capture with this value. Every other response is `workspace-reference`.
- The body is internal data (project codenames, unreleased model aliases, approval references).

The filename comes from the `Content-Disposition` header.

### 5. Trace it into a user session

Searching for the job ID (`frame contains "j_7da93588652930cd"`) finds the same ID in frame 13738. This is a JSON response from the web front end to client `192.0.2.21`:

```json
{"job_id":"j_7da93588652930cd","status":"completed","artifact_id":"a_ca51a39eb3f7c4b0","filename":"model-access-review.csv","revision":1}
```

This ties the worker's fetch from the internal archive to a user's chat session. The restricted file was handed back to `192.0.2.21` as an artifact.

### 6. Flag

```
NVR{model-access-review.csv}
```

## Attack chain summary

```
192.0.2.21 (user)  --chat request-->  198.51.100.24 (DraftBox web)
                                           |  job j_7da93588652930cd
                                           v
                       10.77.10.8 (AI worker) --GET /objects/9f3b-->  10.77.30.9 (archive)
                                           ^                                |
                                           |   restricted CSV <-------------+
                                           |
192.0.2.21 (user)  <--artifact "model-access-review.csv"--  198.51.100.24
```

## Takeaways

- **Look for the odd one out.** Tens of thousands of packets are noise. The signal was one request among 26 from a single host, to a different host, with a different `X-Data-Class`.
- **Reduce first, then search.** Filtering out the user subnet cut the capture to around 150 packets, where the anomaly is obvious.
- **Opaque URLs hide filenames.** The URL (`/objects/9f3b`) says nothing about the file. Use `Content-Disposition` in the response.
- **Correlate on an ID.** The `X-Job-Id` header links the internal fetch to the user-facing response, which answers the "trace the related session" part of the task.
- **Security takeaway.** The AI worker could read `restricted` data from the archive and pass it into a user's session. Access to internal repositories should be checked against the requesting user's permissions, not only the worker's.

## Quick solve script

```python
from scapy.all import rdpcap, TCP, IP, Raw
import re

pk = rdpcap('last_shift.pcapng')
for i, p in enumerate(pk):
    if IP in p and TCP in p and Raw in p:
        d = bytes(p[Raw]).decode('latin1')
        if 'X-Data-Class: restricted' in d:
            # i is 0-based; i + 1 is the Wireshark frame number
            print(i + 1, re.search(r'filename="([^"]+)"', d).group(1))
```
