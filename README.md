# warp-mihomo

One container runs mihomo with a TUN. Other containers use `network_mode: "service:warp-mihomo"` and share that network namespace. Linux auto-redirect mark mode captures public egress, including sockets explicitly bound to the namespace address. Loopback, link-local, private, CGNAT, ULA, IPv4 multicast, and the TUN range stay on the container network. Mihomo marks the front's own dials so those sockets still leave through the container NIC.

The pool runs two protocol-matched tracks into one exit pool `warp-pool`. H3 fronts use QUIC with BBR and feed H3 exits on `162.159.198.1`/`.2` across distinct ports. H2 fronts feed H2 exits on `162.159.198.3`–`254`. Round-robin balances traffic across fronts and active exits. A restart reuses the committed topology and identities in `devices.json`, including in-progress front pool changes, and releases credentials left draining by the previous process.

`WARP_ROTATE` defaults to `1h` (`0` disables it). Each cycle spaces slots across the interval and starts with H2. Each track backs off independently on failure. Multi-front tracks replace one front at a time, then roll their exits onto the updated front pool. Single-front tracks replace the front and first exit together, then roll the remaining exits. Background registration under TUN uses mihomo's marked direct dialer for both registration endpoints.

Each candidate front must pass a direct HTTP 204 test, and each candidate exit must pass an end-to-end HTTP 204 test through its target front pool. The candidate exit joins the observation pool for `WARP_ROTATE_CANARY` (default `15s`, `0` for immediate retest), while consumer traffic stays on existing exits. A second successful probe commits the replacement. A failed attempt keeps the previous route and stages enrolled credentials for retry. Persistence follows the live switch, and write errors leave the live route serving.

Existing connections drain without recreating TUN. The window is 5 minutes by default. For shorter rotation intervals it is half of `WARP_ROTATE`, with a 1-second minimum. After the deadline, the reaper closes remaining TCP and UDP sessions on the retired exit so its track can advance. Front pools stay reserved until their last dependent exit closes.


```sh
docker compose up --build
docker compose exec app wget -qO- https://1.1.1.1/cdn-cgi/trace
```

Defaults are `WARP_FRONTS_H3=2`, `WARP_EXITS_H3=3`, `WARP_FRONTS_H2=1`, and `WARP_EXITS_H2=1`. Set both counts to zero to disable a track while keeping the other enabled. H3 requires `2 * fronts + exits + 1 <= 14` to allow for active devices, retained old fronts, and one candidate exit. The default H3 layout peaks at eight endpoint pairs. IPv4 addresses can be shared across devices in one colo. IPv6 addresses are per device. Destinations see the exit IP.

`WARP_MIXED_PORT` defaults to `1080` (`0` disables it). That port is an unauthenticated HTTP and SOCKS5 listener on every container interface. Anyone who can open it can also reach `DIRECT` destinations, including private addresses. The Compose file publishes it on the host loopback only (`WARP_MIXED_PUBLISH`, default `127.0.0.1:1080:1080`). Set `WARP_MIXED_PUBLISH=1080:1080` to open every host interface, and delete the `ports` block when the listener is off — do not publish `0`. Same-namespace containers use `127.0.0.1:1080`. Other containers on a shared Docker network can reach the container IP without a published port. SOCKS5 names are resolved by mihomo, so prefer `socks5h` or `--socks5-hostname`.

`WARP_TUN=0 ./warp-mihomo run` starts without a TUN. Enrollment accepts the Cloudflare terms of service. When the official API answers 429 (rate limit), enrollment falls back to a browser-style registration endpoint (the service behind m2c.pages.dev) by presenting the frontend's `Origin`/`Referer` headers; set `WARP_FALLBACK_REG_URL` to point elsewhere or `WARP_FALLBACK_REG_URL=off` to disable.

Bypass rules (routing selected domains, CIDRs, or mihomo rules via `DIRECT` instead of `warp-pool`) can be configured with `WARP_DIRECT` (comma-separated domains/CIDRs) and/or a YAML file (`WARP_DIRECT_FILE`, defaulting to `<WARP_DATA>/direct.yaml` if present). Domain entries also resolve DNS directly via `1.1.1.1` DoH.

For production Docker Compose setup, configuration options, verification, and troubleshooting, see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Release

Versions are annotated or lightweight git tags `vMAJOR.MINOR.PATCH`. A `-rc.1` suffix is a prerelease. Pushing the tag runs the release workflow: tests, a native `linux/amd64` and `linux/arm64` image build, a push to `ghcr.io/6kmfi6hp/warp-mihomo`, then a GitHub Release. `main` publishes the moving tag `edge` and does not move `latest`.

`0.1.2` is that release. `0.1` tracks the newest patch in that minor. `1` tracks the newest stable `v1`; there is no `0` tag while the major is 0. `latest` tracks the newest stable release, not a prerelease and not `edge`. `edge` tracks `main`. `sha-` plus the short commit pins the commit that published `edge` or a version.

`warp-mihomo version` prints the version without the leading `v`, the full commit, and the commit time. A local build that does not pass those build args prints `dev`. The first package pushed to GHCR is private until its visibility is changed.

```sh
git tag v0.1.0
git push origin v0.1.0
```
