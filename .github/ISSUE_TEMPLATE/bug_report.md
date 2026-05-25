---
name: Bug report
about: Something is broken in the add-on or gateway
title: "[bug] <one-line summary>"
labels: bug
---

## What happened

<!-- Describe the actual behavior. Paste the full error message if any. -->

## What you expected

<!-- One or two sentences. Reference the README/SECURITY.md section if relevant. -->

## Reproduction

1. ...
2. ...
3. ...

## Environment

- Add-on version (from Splunk Web → Manage Apps, or `cat $SPLUNK_HOME/etc/apps/Splunk_TA_armortext_gateway/default/app.conf`):
- Splunk version (from Splunk Web → About, or `splunk version`):
- Gateway: <docker / bare metal / other>; `armortext-gateway-api` version (`docker exec armortext-gateway cat /opt/armortext/package.json | grep version` or equivalent):
- SHC member or standalone:
- Python: <auto-detected by Splunk, usually 3.9 or 3.13>

## Logs

```text
# Paste relevant lines from:
#  - $SPLUNK_HOME/var/log/splunk/splunk_ta_armortext_gateway.log
#  - splunkd.log (filtered to "armortext")
#  - docker logs armortext-gateway (if gateway is the issue)
#  - browser DevTools network tab (if UI is the issue)
```

## What you tried

<!-- "Restarted splunkd", "Re-pasted CA cert", "Re-ran make build", etc. -->

## Notes for the maintainer

<!-- Anything that doesn't fit the above. Security-relevant bugs:
     STOP, do not file a public issue, use SECURITY.md instead. -->
