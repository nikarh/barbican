# The body of the function nfpm wraps it in.
systemctl daemon-reload
# A running hub restarts with the new version (its UI too); the edges keep their blocks meanwhile.
systemctl try-restart barbican
