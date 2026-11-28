# Demo GIF for the README: `vhs docs/demo.tape` (https://github.com/charmbracelet/vhs)
# Renders docs/images/demo.gif. Run from the repo root with phishlens installed.
Output docs/images/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1280
Set Height 760
Set Padding 18
Set Theme "GitHub Dark"
Set TypingSpeed 35ms
Env COLUMNS "120"

Type "# A Microsoft 365 credential-harvest lure (synthetic sample), analysed offline"
Enter
Sleep 600ms
Type "phishlens analyze samples/01_m365_credential_harvest.eml --offline | head -40"
Enter
Sleep 6s

Type "clear"
Enter
Type "# A legitimate newsletter with 30+ tracked links: must stay clean"
Enter
Sleep 600ms
Type "phishlens analyze samples/06_legit_newsletter.eml --offline | head -16"
Enter
Sleep 5s

Type "clear"
Enter
Type "# All samples at once, with a summary table"
Enter
Type "phishlens analyze samples/ --offline -o out/ --format json"
Enter
Sleep 6s
