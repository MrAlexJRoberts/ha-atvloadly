# Checks on real hardware

What CI can't cover, for changes to how atvloadly, usbmuxd or plumesign run:

- [ ] The log says atvloadly's isolation is verified and the AppArmor profile is enforced
- [ ] The Apple TV and Apple ID are still connected after updating
- [ ] Pairing a new Apple TV
- [ ] Signing in to an Apple ID with two-factor
- [ ] Installing an IPA
- [ ] Refreshing an app, by hand and automatically
- [ ] Restarting usbmuxd, for an Apple TV paired through it
- [ ] MCP on and off
- [ ] Rebooting the host
- [ ] Restoring a backup, and going back to the previous version
- [ ] Nothing in the host's audit log that the profile refused
