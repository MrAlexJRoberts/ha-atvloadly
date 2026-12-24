$0 == "Received packet from invalid interface." {
    count++
    if (count % 250 == 0) {
        print "[atvloadly-haos] Avahi ignored " count " invalid-interface packets (details suppressed)"
        fflush()
    }
    next
}
{ print; fflush() }
