# The body of the function nfpm wraps it in.
systemctl daemon-reload
# A running edge restarts with the new version; its blocks stay in place meanwhile.
systemctl try-restart barbican-edge
