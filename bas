#!/bin/bash

# python3 main.py \
#   --url "http://192.168.2.129/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
#   --params id \
#   --cookie-file ./cookie.txt \
#   --dry-run \
#   --verbose

python3 main.py \
  --url "http://192.168.2.129/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --params id \
  --cookie-file ./cookie.txt \
  --verbose