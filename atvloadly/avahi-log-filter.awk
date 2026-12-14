# Drop ONLY the known interface warning; emit periodic counts so that
# sustained invalid-interface traffic remains visible to administrators.
$0 == "Received packet from invalid interface." {
    count++
    if (count % 250 == 0) {
        print "[atvloadly-haos] Avahi ignored " count " invalid-interface packets (details suppressed)"
        fflush()
    }
    next
}
{ print; fflush() }
