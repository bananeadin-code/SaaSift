# Demo de SaaSift contra OWASP Juice Shop, grabada con VHS:
#   https://github.com/charmbracelet/vhs
#
# Requisitos: Juice Shop en http://localhost:3000 y saasift en el PATH.
#   docker run --rm -d -p 3000:3000 bkimminich/juice-shop
#   vhs docs/demo.tape

Output docs/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1280
Set Height 640
Set Padding 18
Set Theme "Dracula"
Set TypingSpeed 35ms

Hide
Type "export PS1='$ ' && clear"
Enter
Show

Type "# Without calibration, the SPA answers 200 to everything:"
Enter
Type "saasift -u http://localhost:3000 -calibrate=false -js=false -discover=false > /dev/null"
Enter
Sleep 3s

Type "# With calibration, discovery and JavaScript analysis:"
Enter
Type "saasift -u http://localhost:3000 | grep -E '(LOW|MEDIUM|HIGH|CRITICAL)$|Directory listing|stack trace'"
Enter
Sleep 8s