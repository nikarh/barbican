# The body of the function nfpm wraps it in.
systemctl disable --now barbican-edge >/dev/null 2>&1 || true
# Its blocks go with it, if it ever ran (an edge never started may share the table's name with one it didn't make).
if [ -d /var/lib/barbican-edge ] || [ -d /var/lib/private/barbican-edge ]; then
  barbican-edge --config /etc/barbican/edge.conf remove >/dev/null 2>&1 || true
fi
