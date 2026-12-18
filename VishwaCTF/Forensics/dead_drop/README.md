# Dead Drop — Forensics Write-up

| Information | Details |
|---|---|
| Event | VishwaCTF |
| Category | Forensics (network) |
| Attachment | `dead_drop.pcapng` |
| Original link | [dead_drop.pcapng](https://files.ctf7.com/media/challenge_attachments/dead_drop.pcapng) (may no longer be available) |
| Note | Not solved during the competition; solved afterwards |
| Flag | `VishwaCTF{dns_tunnel_r3v34l3d_by_ttl_and_timing}` |
| Author | HackAash |

## Challenge description

> An insider at Meridian Biotech has been exfiltrating research data for 11 days. The SOC flagged an unusual DNS pattern originating from workstation WS-114 (10.0.1.114). All traffic was captured during a 4-hour window. The suspect appears to be using a covert channel to tunnel data out without triggering DLP. Your job:
>
> 1. Analyze the provided PCAP.
> 2. Reconstruct the exfiltrated payload from the DNS traffic.
> 3. Identify the attacker's signaling mechanism in the final UDP packet. The data isn't hidden in the packet body.

## Solution

### 1. Find the tunnel

On opening the file in Wireshark, I found mostly DNS over UDP, plus a small TCP/TLS flow and one final non-DNS UDP packet. Among normal lookups (`google.com`, `teams.microsoft.com`, ...), the workstation queries many short subdomains of `r3s.io`.

List the DNS queries:

```bash
tshark -r dead_drop.pcapng -Y "dns && dns.flags.response==0" \
  -T fields -e frame.number -e ip.src -e ip.dst -e dns.qry.name
```

![DNS queries](screenshots/dns_queries.png)

The `r3s.io` labels, in order, are:

```text
KZUX G2DX MFBV IRT3 MRXH GX3U OVXG C3X8EMJQ 4ZLM L5ZD G5RT GRWD GZC7 MJ4V 65DU NRPW C3TEL52GS3LJNZTX2
```

The labels use only `A–Z` and `2–7`, the Base32 alphabet.

### 2. Remove the decoy chunk

Decoding all the chunks together fails because one of them does not belong. `C3X8EMJQ` is the decoy: it is the only chunk that is not 4 characters long (apart from the final chunk), and it contains `8`, which is not a Base32 character. After removing it and decoding the rest again, I got the flag.

![CyberChef Base32 decode](screenshots/cyberchef_base32.png)

```python
import base64

chunks = ("KZUX G2DX MFBV IRT3 MRXH GX3U OVXG 4ZLM L5ZD "
          "G5RT GRWD GZC7 MJ4V 65DU NRPW C3TEL52GS3LJNZTX2").split()
data = "".join(chunks)
data += "=" * (-len(data) % 8)  # Base32 padding
print(base64.b32decode(data).decode())
```

### 3. The signaling mechanism

The final UDP packet (frame 68, `10.0.1.114:49227` → `185.220.101.47:53412`) carries only `00 00 4f 4b 4f 4b 4f 4b 4f 4b` (`..OKOKOKOK`). The signal is in its headers instead: it is the only packet in the capture with TTL 79 (every other packet has TTL 64), and its source port continues the tunnel's sequential port numbering.

```bash
tshark -r dead_drop.pcapng -Y "udp && !dns" \
  -T fields -e frame.number -e ip.ttl -e udp.srcport -e udp.dstport -e data.data
```

**Interpretation:** the attacker used header-level covert signaling (TTL/port metadata and timing), not the UDP payload, to signal the handling of the dead-drop DNS chunks.

## Flag

```text
VishwaCTF{dns_tunnel_r3v34l3d_by_ttl_and_timing}
```
