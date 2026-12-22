# Record a terminal demo GIF with https://github.com/charmbracelet/vhs
# Usage: vhs docs/demo.tape

Output docs/demo.gif

Set FontSize 14
Set Width 1100
Set Height 640
Set Padding 18
Set Theme "TokyoNight"
Set TypingSpeed 40ms

Type "pathprobe diag --verbose"
Enter
Sleep 8s

Type "pathprobe sni www.microsoft.com www.apple.com --top 5"
Enter
Sleep 5s
