# Regenerates the README demo GIF and the screenshot. Run from the repo root:
#
#   vhs docs/screenshots/demo.tape
#
# Needs vhs (https://github.com/charmbracelet/vhs) and network access: it scans
# real servers, so the verdicts are whatever those servers do that day. The
# badssl.com hosts are public test servers pinned to an old TLS version.
#
# Two vhs 0.12 quirks shape this file. A scan takes a second or two, so the
# tape waits for the result on screen instead of sleeping a fixed time. And a
# Screenshot can capture a frame drawn after the next keystroke, so every
# Screenshot is followed by a pause.

Output docs/screenshots/demo.gif

Require go

Set Shell "bash"
Set FontSize 15
Set Width 1400
Set Height 860
Set Padding 20
Set WindowBar Colorful
Set TypingSpeed 60ms

Hide
Type "go build -o /tmp/pqq-demo/pqq . && export PATH=/tmp/pqq-demo:$PATH && clear"
Enter
Wait@90s
Show

Type "pqq tui cloudflare.com google.com github.com tls-v1-2.badssl.com:1012"
Sleep 500ms
Enter
Wait+Screen@60s /4 targets scanned/
Sleep 3s
Screenshot docs/screenshots/tui.png
Sleep 2s

# Walk down the table: the details box follows the selected target.
Down
Sleep 3s
Down
Sleep 3s
Down
Sleep 3s

# Add a target from the prompt.
Type "a"
Sleep 1s
Type "example.org"
Sleep 500ms
Enter
Wait+Screen@60s /5 targets scanned/
Sleep 3s

# Worst verdict first.
Type "o"
Sleep 3s

# Only the targets with an ML-KEM group.
Type "/"
Sleep 500ms
Type "mlkem"
Sleep 500ms
Enter
Sleep 3s
Escape
Sleep 2s

Type "q"
Sleep 1s
