# warp-mihomo

Docker mihomo TUN + mixed HTTP/SOCKS5 gateway over a rotating Cloudflare WARP MASQUE pool.

```sh
docker compose up --build
docker compose exec app wget -qO- https://1.1.1.1/cdn-cgi/trace
```

Build and test: `CGO_ENABLED=0 go test -tags with_gvisor ./...`
