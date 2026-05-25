ArmorText Gateway for Splunk
============================

Send Splunk alerts, PDF dashboard reports, and search results to ArmorText
conversations with end-to-end encryption. All messages are routed through
an ArmorText gateway over HTTPS to preserve E2E encryption.

Features:
  - Custom alert action: "Send to ArmorText"
  - Send alert text with Splunk token substitution ($name$, $results.count$)
  - Attach search results as CSV
  - Attach rendered PDF dashboards (requires Splunk PDF Export app)
  - Multiple ArmorText account support
  - KV Store-based conversation ACL with role enforcement
  - Audit logging to _internal (sourcetype armortext:audit)
  - Dry-run mode for testing
  - Dark mode UI support

Installation:
  Install on Search Head tier (SHC members via deployer, or standalone SH).
  Configure ArmorText account credentials in the app's Configuration page.
  Add "Send to ArmorText" as a trigger action on any saved search or alert.
  Manage conversation access via the ArmorText Conversation ACL dashboard.
