# 2. Are you affected?

Find your situation. More than one can apply.

## A. A cloud CDN or load balancer ends TLS for you

Examples: Cloudflare, a cloud load balancer, a managed API gateway.

- The provider decides the key exchange with your visitors. You cannot fix it in your own server.
- Many providers already negotiate a hybrid key exchange with modern browsers. Do not assume it; check it.
- The connection from the provider to your own server is a second connection. It has its own settings.

**Do this:** read [page 8](08-cloud.md), and ask the questions on [page 6](06-vendor-questions.md).
**Check:** `pqtk-check your-domain.com`. The checker sees what your visitors see.

## B. You run your own proxy or web server

Examples: nginx, HAProxy, Apache httpd, Caddy, Traefik, or Envoy on your own hosts.

- You control the setting. This is the best case.
- The software must be new enough. A server on OpenSSL 3.0 cannot do it; a server on OpenSSL 3.5 can.
  Source: tests on the official images, [`specs/00-context.md`](../../specs/00-context.md) sections 4.1 and 4.3, tested 2026-12-02.
- A server can list the new key exchange and still not use it. The toolkit tests that.

**Do this:** [page 3](03-first-hour.md).
**Check:** `pqtk-probe check your-host:443 --profile pq-required`.

## C. You run Kubernetes

- The ingress controller or gateway ends TLS. Each one has a different setting, and some have none.
- A cloud load balancer in front of the cluster is situation A also.

**Do this:** read [Kubernetes](../kubernetes.md).
**Check:** run the cluster audit. It checks every TLS endpoint from inside the cluster.

## D. You have only SaaS

Examples: hosted email, a hosted shop, a hosted CRM. You run no server.

- You cannot change a setting. Your vendors must do it.
- Your work is to ask, and to write down the answers.

**Do this:** [page 6](06-vendor-questions.md).
**Check:** `pqtk-check` works on a vendor's public domain also. It reads only what every visitor can see.

## In every situation

- **SSH.** If you log in to servers with SSH, see [page 3](03-first-hour.md), step 3.
- **VPN tunnels.** If you have tunnels between sites, see [VPN pre-shared keys](../vpn-psk.md).
- **Old secrets.** Passwords and keys that crossed an old connection stay exposed. See [page 9](09-rotate.md).

Next: [3. The first hour](03-first-hour.md)
