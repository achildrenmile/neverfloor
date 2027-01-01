#!/bin/bash
# Gets or renews the certificate of Let's Encrypt, on the server, as root. install.sh puts it there as neverfloor-cert with a daily
# timer. The name is proven on port 443 itself (TLS-ALPN-01): no further port, no token. For that the decoys rest some seconds, but
# only when a new certificate is due.
# CA=https://acme-staging-v02.api.letsencrypt.org/directory tries it without using the result.
set -euo pipefail
. /etc/neverfloor/env
name=$PUBLIC_HOST; pem=/etc/neverfloor/public.pem; real=https://acme-v02.api.letsencrypt.org/directory; ca=${CA:-$real}
if [[ ! $name =~ [a-z]$ ]]; then echo "$name is no name, so there is no certificate for it"; exit 0; fi
# Two calls: together with -checkend openssl leaves the name out.
if [[ $ca == "$real" ]] && openssl x509 -in $pem -noout -checkend $((${DAYS:-25}*86400)) >/dev/null 2>&1 &&
  openssl x509 -in $pem -noout -checkhost "$name" | grep -q "does match"; then
  echo "still good"; exit 0
fi
names=(--domains "$name")
here=$(getent ahostsv4 "$name" | awk 'NR==1{print $1}') || { echo "$name is not in the DNS" >&2; exit 1; }
if [[ $here && $(getent ahostsv4 "argocd.$name" | awk 'NR==1{print $1}') == "$here" ]]; then names+=(--domains "argocd.$name"); fi
umask 077; store=/var/lib/neverfloor-cert; [[ $ca == "$real" ]] || store+=-test; mkdir -p $store
trap 'systemctl start neverfloor' EXIT
systemctl stop neverfloor
timeout 120 lego --accept-tos --server "$ca" --email "admin@$name" --path $store --tls "${names[@]}" run
[[ $ca == "$real" ]] || { echo "the test went well"; exit 0; }
cat "$store/certificates/$name.crt" "$store/certificates/$name.key" >$pem.new
chgrp neverfloor $pem.new; chmod 0640 $pem.new; mv $pem.new $pem
echo "new certificate for $name"
