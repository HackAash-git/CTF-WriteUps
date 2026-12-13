# Hashphobia — Misc Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Misc |
| Attachment | None (SHA-256 supplied in the description) |
| Flag | `spooky{a1way5_h45h_5u5_f1les_4nd_ch3ck_review5}` |
| Author | HackAash |

A SOC coworker shared the SHA-256 of a suspicious executable. Looking up the hash on VirusTotal led to two pieces of the flag: one in a community comment and one on the server the script contacted.

## 1. Look up the SHA-256

```text
f854432d21db979021f45b85384b7f2d6500fa2f62981c87ebba79b3d46f1a7b
```

VirusTotal identified the sample as `case-telemetry.sh`, a 138-byte Bash script. Its **Behavior** tab recorded the command it ran, which made it possible to follow the request without executing the sample locally. [VirusTotal behavior report](https://www.virustotal.com/gui/file/f854432d21db979021f45b85384b7f2d6500fa2f62981c87ebba79b3d46f1a7b/behavior)

![VirusTotal details: case-telemetry.sh](screenshots/vt_details.png)

![VirusTotal behavior: curl command](screenshots/vt_behavior_curl.png)

```bash
curl --connect-timeout 5 --max-time 10 http://18.117.181.107/
```

The sandbox captured this response:

```text
status=nah; message=what's the magic word?
```

![VirusTotal highlighted text: server response](screenshots/vt_highlighted_text.png)

## 2. Recover the ending from the community comment

In the **Community** tab, `thehackerguy` mentioned a similar script that printed the string below. Decoding it as Base64 produced a fragment ending in a closing brace, which fixed its position at the end of the flag. [VirusTotal community comment](https://www.virustotal.com/gui/file/f854432d21db979021f45b85384b7f2d6500fa2f62981c87ebba79b3d46f1a7b/community)

![VirusTotal community comment](screenshots/vt_community_comment.png)

```bash
printf '%s' 'NG5kX2NoM2NrX3JldmlldzV9' | base64 -d
```

```text
4nd_ch3ck_review5}
```

## 3. Send the magic word

The prompt suggested the word `please`. Requesting `/please` returned 404, and sending `X-Magic-Word: please` returned the original prompt. The clue was in the response itself: the question appeared in a field named `message`. Sending the word in an HTTP header named `Message` succeeded.

```bash
curl -sS -H 'Message: please' 'http://18.117.181.107/'
```

```text
status=ok; payload=c3Bvb2t5e2Exd2F5NV9oNDVoXzV1NV9mMWxlc18=
```

Decoding the payload gave the opening fragment, including its trailing underscore:

```bash
printf '%s' 'c3Bvb2t5e2Exd2F5NV9oNDVoXzV1NV9mMWxlc18=' | base64 -d
```

```text
spooky{a1way5_h45h_5u5_f1les_
```

## Flag

Joining the server payload and the comment fragment gives:

```text
spooky{a1way5_h45h_5u5_f1les_4nd_ch3ck_review5}
```
