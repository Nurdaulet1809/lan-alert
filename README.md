# LAN Alert

Send a full-screen alert to other computers on the local network with one command.

Useful in an office or control room when something urgent happens and you need every screen to show it
right now, not when people next check the chat.

```bash
python lan_alert.py send "Server room: power failure" --title "ATTENTION" --level alarm
```

On every receiving PC a full-screen window appears on top of everything:

| Level     | Look                 |
|-----------|----------------------|
| `alarm`   | red, with a siren    |
| `warning` | orange               |
| `info`    | blue                 |

## Security

Messages are signed with HMAC-SHA256 using a shared key, so nobody on the network can fake an alert.
Old messages (more than 2 minutes) are rejected to prevent replay.

## Usage

```bash
python lan_alert.py genkey          # creates alert_secret.txt, copy it to every PC
python lan_alert.py listen          # run on each receiving PC (for example, at Windows startup)
python lan_alert.py send "Text"     # send to the whole subnet (UDP broadcast)

# other targets
python lan_alert.py send "Text" --net 192.168.1.255      # another subnet
python lan_alert.py send "Text" --host 192.168.1.20      # one PC (can be repeated)
python lan_alert.py send "Text" --hosts-file hosts.txt   # list of IPs
python lan_alert.py send "Text" --local                  # test on this PC only

python lan_alert.py selftest        # check without showing a window
```

UDP port 47800 must be allowed in the firewall on receiving PCs.

## Tech

Pure Python 3.8+ standard library: `socket`, `hmac`, `tkinter`, `winsound`. No dependencies.

## License

MIT
