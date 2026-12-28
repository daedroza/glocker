# Manual uninstall (escape hatch)

Normally you remove glocker with:

```bash
sudo glocker -uninstall "<reason>"
```

This page is the **fallback** for when that can't run — the daemon is dead, the
config is gone, there's no terminal for the typing gate, or the binary is broken.
It reverts everything by hand instead of through glocker.

Everything here needs **root**. That's by design: glocker restricts your `sudo`
during active focus sessions, and a determined removal shouldn't be a
one-keystroke reflex. Root is still reachable — it's just not the `sudo`
shortcut.

## Step 0 — become root

In rough order of least disruption:

1. **Pause or end your focus session** (`glocker -pause <duration>` or
   `glocker -pause permanent`), then `sudo -i`. No reboot. Use this for
   anything that isn't urgent.
2. **Recovery mode.** Reboot, pick the recovery / "Advanced options" entry in
   GRUB, drop to a root shell. Always works unless GRUB itself is
   password-protected — but you lose your session. This is the "it's broken and I
   can't wait" path.
3. **`su -`** — only if the root account has a password you set (on most desktop
   installs it's locked, so this won't work).

`sudo` being blocked during focus is *not* a lockout: options 2 and 3 don't go
through sudoers.

## Step 1 — stop the daemon

It re-applies enforcement (browser policies, sudoers, polkit) on focus changes
and every ~60s, so stop it first or your edits get overwritten:

```bash
systemctl stop glocker glockpeek
systemctl disable glocker glockpeek
```

(`Restart=always` only re-runs a *crashed* service; an explicit `stop` stays
stopped.)

## Step 2 — remove browser policies

Remove glocker's managed Chromium-family focus policies and Firefox policy
entries:

```bash
rm -f /etc/opt/chrome/policies/managed/glocker-focus.json \
      /etc/chromium/policies/managed/glocker-focus.json \
      /etc/brave/policies/managed/glocker-focus.json \
      /etc/opt/edge/policies/managed/glocker-focus.json
rm -f /var/lib/glocker/firefox-focus-policy.json
# Firefox: remove glocker's WebsiteFilter.Block entries from /etc/firefox/policies/policies.json
# (or delete the file if glocker was the only thing using it).
```

If upgrading from an older install that edited `/etc/hosts`, also delete from
its marker to the end:

```bash
sed -i '/### GLOCKER START ###/,$d' /etc/hosts
```

## Step 3 — restore sudo and polkit

Remove glocker's sudoers negation drop-in and focus-only polkit rule:

```bash
rm -f /etc/sudoers.d/zz-glocker /etc/sudoers.d/glocker
rm -f /etc/polkit-1/rules.d/00-glocker.rules /etc/polkit-1/rules.d/40-glocker.rules
```

If upgrading from an older install that removed your admin group or moved
sudoers drop-ins, check `/var/lib/glocker/sudo/takeover.json` and put those
back before removing `/var/lib/glocker/sudo`:

```bash
cat /var/lib/glocker/sudo/takeover.json
gpasswd -a <user> <group>                        # for each entry in removed_groups
mv /var/lib/glocker/sudo/moved/<file> /etc/sudoers.d/   # for each entry in moved_files
rm -rf /var/lib/glocker/sudo
```

Older installs edited `/etc/sudoers` instead. If it has a line ending in
`# GLOCKER-MANAGED`, delete it with `visudo` (never edit the file directly — a
broken `/etc/sudoers` breaks `sudo` for everyone).

## Step 4 — remove glocker's files

```bash
rm -f /usr/local/bin/glocker /usr/local/bin/glocklock \
      /usr/local/bin/glockpeek /usr/local/bin/glockdoc
rm -f /etc/systemd/system/glocker.service /etc/systemd/system/glockpeek.service
systemctl disable --now glockdoc.timer 2>/dev/null   # the glockdoc heartbeat timer
rm -f /etc/systemd/system/glockdoc.timer /etc/systemd/system/glockdoc.service
rm -f /etc/cron.d/glocker-doc          # the glockdoc heartbeat cron (older installs / no systemd timer)
rm -f /etc/sudoers.glocker.backup
rm -f /var/lib/glocker/focus.json
rm -rf /var/glocker                    # the socket dir
rm -rf /etc/glocker                    # includes e2e.key (your encryption key); keep a copy to reinstall without -connect
rm -f /etc/opt/chrome/policies/managed/glocker.json \
      /etc/chromium/policies/managed/glocker.json \
      /etc/brave/policies/managed/glocker.json \
      /etc/opt/edge/policies/managed/glocker.json
groupdel glocker
systemctl daemon-reload
```

`/var/lib/glocker/glockpeek.db` is the local dashboard's database (your synced
history). Delete it only if you don't want that data:

```bash
rm -f /var/lib/glocker/glockpeek.db
```

Optional leftovers (logs, browser bits and small state files, harmless to keep):

```bash
rm -rf /var/log/glocker/ /var/log/glocker-*.log /var/log/glocker-*.jsonl
# Firefox: in /etc/firefox/policies/policies.json delete the glocker@nibrahim.net.in
#          ExtensionSettings entry and DisablePrivateBrowsing (any earlier values
#          are in /var/lib/glocker/firefox-policies.json), then:
rm -f /usr/local/share/glocker/glocker.xpi /var/lib/glocker/firefox-policies.json
rm -rf /usr/local/share/glocker/       # also holds lock-background.png
rm -f /var/lib/glocker/extensions.json # legacy -extend cooldown state (from older versions)
# GNOME (as your user):
#   rm -rf ~/.local/share/gnome-shell/extensions/glocker-usage@glocker.app
#   then drop 'glocker-usage@glocker.app' from:
#   gsettings get org.gnome.shell enabled-extensions
```

## Step 5 — verify

```bash
pgrep -a glocker || echo "no glocker processes"
ls /etc/sudoers.d/zz-glocker /etc/polkit-1/rules.d/00-glocker.rules 2>/dev/null || echo "sudo/polkit clean"
sudo -v && echo "sudo works"
```

If all three look right, glocker is fully removed.
