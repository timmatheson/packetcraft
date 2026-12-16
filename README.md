# packetcraft

A small, scapy-style TCP/IPv4 packet crafter written in bash.

`packetcraft.sh` builds an IPv4 + TCP packet byte by byte, with correct IP and TCP checksums. It can then:

- print a field-by-field breakdown (like scapy's `.show()`)
- print a hexdump
- write the packets to a `.pcap` file you can open in Wireshark or tcpdump
- send the packets over a raw socket

> **Only send packets to hosts you own or are authorized to test.**

## Requirements

| Feature | Needs |
| --- | --- |
| Building, `--show`, `--hex`, `--pcap` | bash, `xxd`, `od`, `awk` |
| Source IP auto-detection | `route` + `ipconfig` on macOS, `ip` on Linux |
| `--send` | root and `python3` (only used to open the raw socket) |

It runs on macOS and Linux.

## Quick start

```bash
chmod +x packetcraft.sh

# Build a SYN with an MSS option, then print it (with no action flag, the defaults are --show --hex)
./packetcraft.sh --dst 10.0.0.5 --dport 80 --flags S --mss 1460

# Write an HTTP request segment to a pcap
./packetcraft.sh --dst 10.0.0.5 --dport 80 --flags PA \
  --data $'GET / HTTP/1.0\r\n\r\n' --pcap out.pcap

# Send three SYNs to port 443
sudo ./packetcraft.sh --dst 10.0.0.5 --dport 443 --flags S --count 3 --send
```

## Example output

```
$ ./packetcraft.sh --src 192.168.1.10 --dst 10.0.0.5 --sport 40000 --seq 1000 --id 1 --flags S --mss 1460
###[ IP ]###
  version   = 4
  ihl       = 20
  tos       = 0x00
  len       = 44
  id        = 1
  flags     = DF
  frag      = 0
  ttl       = 64
  proto     = tcp
  chksum    = 0x6f14
  src       = 192.168.1.10
  dst       = 10.0.0.5
###[ TCP ]###
  sport     = 40000
  dport     = 80
  seq       = 1000
  ack       = 0
  dataofs   = 24
  flags     = SYN
  window    = 65535
  chksum    = 0x2bf7
  urgptr    = 0
  options   = 020405b4
  payload   = 0 bytes
00000000: 45 00 00 2c 00 01 40 00 40 06 6f 14 c0 a8 01 0a  E..,..@.@.o.....
00000010: 0a 00 00 05 9c 40 00 50 00 00 03 e8 00 00 00 00  .....@.P........
00000020: 60 02 ff ff 2b f7 00 00 02 04 05 b4              `...+.......
```

## Options

`--dst` is the only required option. Run `./packetcraft.sh --help` to see the full list.

### IP layer

| Option | Description | Default |
| --- | --- | --- |
| `--src IP` | Source address | The source address of the route to `--dst` |
| `--dst IP` | Destination address | Required |
| `--ttl N` | Time to live | `64` |
| `--id N` | IP identification | Random |
| `--tos N` | Type-of-service byte | `0` |
| `--no-df` | Clear the Don't Fragment bit | DF is set |

### TCP layer

| Option | Description | Default |
| --- | --- | --- |
| `--sport N` | Source port | Random, 1024–65535 |
| `--dport N` | Destination port | `80` |
| `--flags STR` | Any of `F S R P A U E C` (for example `S`, `SA`, `PA`, `FA`, `R`). Case doesn't matter. | `S` |
| `--seq N` | Sequence number | Random |
| `--ack N` | Acknowledgment number | `0` |
| `--win N` | Window size | `65535` |
| `--urg N` | Urgent pointer | `0` |

Flag letters: `F` FIN, `S` SYN, `R` RST, `P` PSH, `A` ACK, `U` URG, `E` ECE, `C` CWR.

### TCP options

| Option | Description |
| --- | --- |
| `--mss N` | Maximum Segment Size (kind 2) |
| `--wscale N` | Window Scale (kind 3) |
| `--sackok` | SACK-Permitted (kind 4) |
| `--tcpopt HEX` | Raw option bytes, added after the options above. Spaces and colons are ignored. |

The options are added in the order above and padded with NOPs (`01`) to a 4-byte boundary. Together they can be at most 40 bytes.

### Payload

| Option | Description |
| --- | --- |
| `--data STR` | Payload as text. Use bash `$'...'` quoting for escapes such as `\r\n`. |
| `--data-hex HEX` | Payload as hex, e.g. `deadbeef`. Spaces and colons are ignored. |

If you give both, the one that comes last on the command line is used.

### Actions

If you don't give `--show`, `--hex`, `--send` or `--pcap`, the script uses `--show --hex`.

| Option | Description | Default |
| --- | --- | --- |
| `--show` | Print a field-by-field breakdown | |
| `--hex` | Print a hexdump | |
| `--pcap FILE` | Write the packets to a pcap file (link type 101, raw IPv4). Overwrites `FILE`. | |
| `--send` | Send over a raw socket (needs root and python3) | |
| `--count N` | Number of packets | `1` |
| `--interval SEC` | Delay between packets, in seconds (passed to `sleep`, so fractions work) | `0` |
| `--inc-sport` | Add 1 to the source port for each packet | Off |

## Sending several packets

With `--count N`:

- The IP ID goes up by one for each packet.
- The sequence number stays the same for every packet.
- The source port stays the same unless you pass `--inc-sport`, which wraps from 65535 back to 1.

## Notes

- **macOS byte order:** BSD raw sockets with `IP_HDRINCL` expect the IP total length and fragment offset in host byte order. On macOS the script swaps those two fields before it sends the packet. Set `TCPCRAFT_NO_SWAP=1` to turn the swap off. The swap only affects `--send`. The `--show`, `--hex` and `--pcap` output is always in network byte order.
- **Your own kernel may send an RST:** The kernel doesn't know about connections you craft by hand. If the target replies with a SYN-ACK, your machine will usually answer it with an RST. To stop that, add a firewall rule that drops outgoing RSTs to the target.
- **pcap timestamps** are in whole seconds.
- **IPv4 only:** IP options, IPv6 and fragmentation aren't supported.
- **Inspecting the pcap:** `tcpdump -nr out.pcap` or open the file in Wireshark.

## How it works

The script builds each packet as a hex string:

1. It builds the TCP header with the checksum set to zero.
2. It computes the TCP checksum (RFC 1071) over the IPv4 pseudo-header, the TCP header, the options and the payload.
3. It builds the 20-byte IPv4 header and computes its checksum.
4. It joins the IP header, TCP header, options and payload together.

`xxd -r -p` turns the hex into binary for the hexdump and the pcap file. To send, a short inline Python snippet opens a raw socket with `IP_HDRINCL` and sends the bytes.
