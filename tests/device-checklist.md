# Checks on real hardware

CI runs the image behind a simulated Supervisor, with no Apple TV, no Apple ID and no AppArmor. Anything that changes how atvloadly, usbmuxd or plumesign run (users, capabilities, AppArmor, file ownership, the network) needs these checks on Home Assistant OS with a real Apple TV before it is released. Go through them on a local build first (`scripts/package-local.sh`, then install it from **Local apps**), and again after updating to the published version.

Commands below run in the host's shell: the Terminal & SSH app with protection mode off, or the HAOS console. The published app's container is `app_d37c76ea_atvloadly`; for a local build, `docker ps` shows its name, so use that instead.

## Before you start

- [ ] Take a partial backup of the app (**Settings → System → Backups → Create backup → Partial**, select the app). It is the way back if a check fails.
- [ ] Note the version you're starting from, and that at least one Apple TV is paired and at least one sideloaded app is installed and signed.

## Update and start

- [ ] Update (or install the local build). The app starts, and the log has `Auditing persistent signing/database file permissions` and no `atvloadly is not isolated as expected`.
- [ ] The web UI opens from the sidebar, and every page loads: devices, apps, the Tools page (its WebSocket connects) and an app's activity log.
- [ ] Sensitive files are root-only:

  ```sh
  docker exec app_d37c76ea_atvloadly sh -c 'stat -c "%a %U:%G %n" /data /data/config.yaml /data/PlumeImpactor /data/PlumeImpactor/accounts.json /data/keys /data/keys/* /data/PlumeImpactor/pairing_files /data/PlumeImpactor/pairing_files/* /data/lockdown /data/lockdown/* 2>&1'
  ```

  Folders `700 root:root`, files `600 root:root`. A missing path is fine if you've never used that feature.

## Apple TV and Apple ID

- [ ] An Apple TV that was paired before still shows as connected, without pairing again.
- [ ] Pair an Apple TV from scratch: remove it in the web UI and on the Apple TV, then pair. The new pairing record still works after an app restart.
- [ ] The Apple ID is still signed in, with no new login or two-factor prompt.
- [ ] Upload an IPA and install it. It opens on the Apple TV.
- [ ] Refresh an installed app by hand. It re-signs and still opens.
- [ ] Leave it until the next automatic refresh. The log shows the refresh, and the app still opens.
- [ ] With notifications set up, a refresh failure or update reaches the phone (turn the Apple TV off during a manual refresh to force one).

## Backups, restore and recovery

- [ ] Take a partial backup of the app, then restore it. The app starts, the checks above still pass (permissions included), and the Apple TV and Apple ID still work.
- [ ] Restore the backup from before the update. The previous version comes back with its data and works. Update again afterwards.
- [ ] Restart the app, then reboot the host. Each time it comes back without help, and the Apple TV and Apple ID still work.
- [ ] Stop usbmuxd and then refresh an app; atvloadly starts usbmuxd again and the refresh works:

  ```sh
  docker exec app_d37c76ea_atvloadly sh -c 'kill "$(pidof usbmuxd)"'
  ```

- [ ] If you use MCP: with it on, `/mcp` answers with the token on `127.0.0.1:<service_port>` from Home Assistant's host, and nothing else does; with it off, that port is closed.

## After the release is published

- [ ] Both images' build provenance verifies, as [SECURITY.md](../SECURITY.md#verifying-an-image) shows.
- [ ] Home Assistant installs the published version, and the update checks above pass on it.

## AppArmor profile and unprivileged user

These are for the change that adds a custom AppArmor profile and runs atvloadly, usbmuxd and plumesign without root. That change has not been released; this is what it must pass first.

- [ ] Start with the profile in complain mode (`flags=(complain)` on its `profile` line). Go through every check above, then look for what the profile would have refused. On HAOS the kernel logs AppArmor's decisions with `apparmor="ALLOWED"` (complain) or `apparmor="DENIED"` (enforce) and the profile's name; read them in the host's kernel log (`dmesg | grep apparmor`). That command hasn't been confirmed on HAOS yet, so if it shows nothing, find where your HAOS version logs AppArmor messages before taking that as a clean result.
- [ ] Add what the checks needed to the profile, switch it to enforce, and go through every check again. No `DENIED` lines for the app's profile.
- [ ] The services run as the unprivileged user, with no capabilities:

  ```sh
  docker exec app_d37c76ea_atvloadly sh -c 'for p in $(pidof atvloadly usbmuxd); do grep -E "^(Name|Uid|CapEff)" /proc/$p/status; done'
  ```

  `Uid` not `0`, `CapEff` all zeros. plumesign only runs during a signing, so check it in the log of a refresh instead.
- [ ] An update from the previous version with existing data moves ownership of the data to the new user, and pairing, the Apple ID and refreshes still work without signing in or pairing again.
- [ ] Rolling back by restoring the previous version's backup still works.
