# Tailscale Patches

Module: `tailscale.com`. Base: Tailscale `v1.106.7`, commit
`d2641f8fb86254fe12d145ff57e6846603ef0257`. Go: `1.27.4`.

This fork carries the changes that shunpike needs from Tailscale's
magicsock and DERP client. Shunpike connects peers over direct UDP paths
and runs QUIC across them with quic-go. It uses DERP only to signal
those connections, and it keeps relayed data denied unless the embedding
application permits the peer.

## Tags and History

The fork tag format is `<upstream-version>-shunpike.<n>`.

- `v1.104.2-shunpike.1`, the first release, points at the earlier,
  finer history: one commit per patch and follow-up fix.
- `v1.104.2-shunpike.2` is the first tag on the consolidated history,
  which groups the same patches into three commits by area. Its Go code
  is the same as `v1.104.2-shunpike.1`; only this file and the fork CI
  workflow differ.
- Both tags carry the patches on Tailscale `v1.104.2` and stay published.
- `v1.106.1-shunpike.1` carries the same patches on Tailscale `v1.106.1`,
  with the bind receive fix as a fourth commit.
- `v1.106.1-shunpike.2` adds the local network patch, and
  `v1.106.1-shunpike.3` adds the denial fact patch. Both tags keep the commits
  they were published with.
- `v1.106.1-shunpike.4` is the first tag on the seven commits of Commit
  Layout, which regroup all of these patches and add T14 and T15.
  `v1.106.1-shunpike.5` adds a fix to the Linux `SendSegments` test,
  `v1.106.1-shunpike.6` adds the T8 status hold, and `v1.106.1-shunpike.7`
  makes the T8 validated-path function synchronous and shows a validated path
  in status before any send. `v1.106.1-shunpike.8` replaces that function with
  `DirectPathFunc`, which publishes every change to a peer's direct path, and
  returns status to upstream's. `v1.106.1-shunpike.9` also resets the
  endpoint states when a rebind's IPv4 bind fails, so a pong the closed
  socket already read cannot renew the path, and `v1.106.1-shunpike.10` adds
  a fork CI job that checked shunpike's direct-path model against this fork.
  Each tag keeps the commits it was published with.
- `v1.106.7-shunpike.1` is the first tag on Tailscale `v1.106.7`. It carries the seven commits of Commit Layout, with fork CI linting the fork's own lines, lint fixes that leave behavior unchanged, and T16 in the DERP commit. The untagged tip before T16, `59b164f91`, stays on `kept/59b164f9`.
- `v1.106.7-shunpike.2` replaces the T8 revalidation of new peer endpoints and the status and publication hold with a 2.5 s silence window, and adds refresh-only matching of late replies and the obsolete-timeout guard. `v1.106.7-shunpike.1` and `kept/59b164f9` stay as published.
- `v1.106.7-shunpike.3` is `v1.106.7-shunpike.2` with lint and test cleanups that leave behavior unchanged.
- `main` gets its next tag when a shunpike tag depends on it.

## Patch Inventory

Transport policy changes are opt-in. Default `magicsock.Options` and a
`derphttp.Client` without `StreamDial` retain upstream transport policy.
T9, T10, T11, T13, T15, T17, T18, T19, T20, T21 and T22 change behavior for all
callers: T9 fixes the bind receive shutdown contract, T10 the static-endpoint
read, T11 the DERP mirror of handshake retries, T13 the rebind on a netcheck send
error, T15 reads the assume-network-up knob once, T17 the port of local IPv6
endpoints, T18 a test helper, T19 the queueing of discovery messages for a relay,
T20 an unlocked read of the home region, T21 the netcheck mapping verdict, and
T22 how `net/wsconn` closes on a message of the wrong type. T8 does so in one
respect: a peer never has two heartbeat timers. T12 changes behavior on Android
only.

Each patch lives in one commit of Commit Layout below: DERP, UDP path,
Android local network, GSO trains or Fixes.

| Patch | Commit | Why | Intent | Tests |
|---|---|---|---|---|
| T1 | DERP | Shunpike keeps data on direct paths and denies relayed data unless the application permits the peer. | Decide each non-disco DERP data send with `Options.RelayedDataAllowed`; nil permits upstream traffic. Count refused copies through `DERPDataSuppressed()`. Disco and direct UDP stay independent. | `TestRelayedDataAllowedPerPeer` |
| T2 | UDP path | QUIC path MTU probes must not be fragmented, and shunpike keeps path MTU discovery off unless magicsock reports DF. | Apply `Options.QUICDontFragment` before exposing each UDP socket, including rebinds and every socket of a multi-socket group; report the contract with `SupportsDF()`. | `TestQUICDontFragmentOnRebind` (Linux) |
| T5 | DERP | Shunpike's signaling service serves DERP over a WebSocket whose credentials the embedding application supplies. | Dial authenticated DERP streams through `Client.StreamDial` and `Options.SignalingRegions`. Own streams through handshake failure, cancellation and Close; use the connect watchdog. A region with no nodes returns an error instead of panicking. | `TestStreamDialEveryConnect`, `TestSignalingRegionDial` |
| T7 | UDP path | Shunpike's coordination protocol accepts at most 64 endpoints per registration or host, and registrations and CallMeMaybe messages should carry the same ones. | Cap CallMeMaybe endpoints only when `MaxCallMeMaybeEndpoints` is positive. Export `CapEndpoints` for the same registration selection: STUN, port-mapped and explicitly configured addresses, IPv4, then IPv6, with stable order in each group. | `TestCallMeMaybeEndpointCap`, `TestCapEndpointsOrder`, `TestCapEndpointsKeepsExplicitConfFirst` |
| T8 | UDP path | With relayed data denied, a lost direct path stops data, so shunpike needs the path back quickly and a signal to probe its QUIC connections when it is. A path behind a deep queue answers late, not never, so a fixed round-trip deadline would withdraw a path that still works. A queue can also delay pongs past any window while the peer keeps acknowledging data, which shows that the path works. | Opt in with `Options.DirectPathRecovery` to keep a direct path while it answers and to recover it quickly when it does not. A direct best address is trusted until `directPathSilenceWindow` (2.5 s) after its last accepted direct pong, or after the receipt of the last pair accepted from `Options.DirectPathProgress`, never past upstream's 6.5 s trust bound, whatever the path's round trip: a direct pong or an accepted pair renews the window (received data by itself does not), so a slow path stays and a silent one is withdrawn within it. The package probes each peer itself, on one timer per peer, for as long as the peer stays in the network map, so the caller needs no probe of its own; each delay is drawn within a fifth of its nominal value. A peer has recent data if a packet was sent to it in the last 5 s. A trusted path is pinged every 250 ms with recent data and every 500 ms without, and every 150 ms once it has been silent for that cadence plus 250 ms. With no trusted direct path every candidate is pinged, every 500 ms with recent data and otherwise at delays that double from 500 ms to 5 s; the peer is asked to call back with the first of those pings and again with the first one 5 s or more after it was last asked. A backed-off delay returns to 500 ms when a full network map update brings a new endpoint or disco key, on a rebind, on a CallMeMaybe or a new disco ping from the peer, and when heartbeats are enabled again. A trusted UDP peer relay path keeps being pinged while no direct path is trusted. UDP path lifetime probing never starts under `DirectPathRecovery`: its first probe is scheduled only by upstream's heartbeat when a session goes idle, and `runHeartbeat` returns after the probe tick, before that. A peer whose heartbeats are disabled, an expired peer, a WireGuard-only peer and a removed peer have no probe timer, so a direct path to a peer with heartbeats disabled lapses unless something else pings it. No peer has a probe timer while the connection has no private key; once it has a key again, every peer that may be probed is probed with no further event. Arming the heartbeat timer always stops the one before it, with and without `DirectPathRecovery`, so a peer never has two. A peer-relay best address keeps upstream's 6.5 s trust. `onSilenceExpiry` is the only function that ends a window because of silence (a pong or an accepted pair replaces the window; a clear, a rebind or a relay takeover stops it). It moves the freshness boundary to the deadline and publishes the clear; for a peer that may be probed it then pings every candidate at once, and for one with recent data it also starts `ReSTUN`. Without `DirectPathRecovery` an expired trust publishes nothing on its own; the next mutator publishes the clear. A new peer endpoint (network map, CallMeMaybe or an incoming ping) is pinged, if the peer may be probed, without disturbing the path in use: no hold, no recovery episode, no publication, and a candidate that is not `betterAddr` takes over only after the silence ends. A local rebind opens a recovery episode with one freshness boundary and rejects stale pongs for path selection. A reply under 5.0 s old matches its ping as upstream. From 5.0 s up to, not including, 15 s it is late: it only renews the window of the direct best address it came over, and only for a heartbeat or CLI ping sent after the episode began and during the address's current tenure (`bestAddrSince`); it runs no callback or switch, and a late reply to any other ping (discovery, UDP lifetime) does not renew the path. From 15 s on it matches nothing and has none of a pong's effects. Under recovery the timeout of a ping sent before the best address was last confirmed, by a pong or an accepted pair, leaves that address for the recovery that is running. `Options.DirectPathProgress`, if set, keeps a trusted path whose pongs are late: once per probe tick, and only while the trusted direct path has been silent for its cadence plus 250 ms, the package calls it, with no lock held, for the send and receipt times of the newest packet the caller sent on that path and had acknowledged. Both times need `time.Now`'s monotonic reading. An accepted pair extends an open window to 2.5 s after the receipt time and the trust bound to 6.5 s after it. It never opens a window, changes the address, moves `bestAddrAt` or restores an untrusted path, so the path is pinged every 150 ms until a pong. A pair is accepted only if its packet was sent less than 15 s ago, during the address's current tenure, after the current recovery episode began and after the last packet to or from the peer that used another route (another address, a peer relay or DERP), and if it moves the end of the window later. Under recovery a disco key change of a peer that has a best address moves the freshness boundary to the change, so nothing sent before it counts; until a pong, for up to 5 s, that peer then counts as in recovery, so a change of the local endpoints in that time also sends it a CallMeMaybe. The caller must report only what the peer could not have produced without receiving the packet. Two limits apply: a lazy endpoint's `FromPeer` maps a WireGuard packet from an unknown source to the peer without marking another route, and a QUIC transport with 0-RTT enabled can report a 0-RTT packet it had declared lost as acknowledged by a later 1-RTT acknowledgment. Announce changed local endpoints to data-active peers and peers in the first 5 s of recovery. Publish the peer's direct path through `Options.DirectPathFunc`, once at the end of each change to it, synchronously with the endpoint lock held (and the Conn lock where the caller holds it): each trusted direct pong for the best address (`Changed` true for a first validation or a switch, false for a refresh), each accepted progress pair (`Changed` false, `FromProgress` set) and each clear (a disco key change, a cleared best address, revalidation, rebind, ping timeout, send error, silence loss, the peer's removal). The value carries the address, the disco key it was validated under, the round-trip time of the reply behind it (`Latency`, zero on a clear and on an accepted pair) and `ValidUntil`, the end of the silence window clipped to the trust bound; `Hold` is never set. A removed endpoint publishes nothing after its removal clear. The function must be cheap, must not block and must not call back into the Conn. A CallMeMaybe omission clears both advertisement marks and keeps the current best address; recovery never deletes the best address, and ping timeouts still clear a dead path. Shunpike classifies a direct path from the published value; `PeerStatus.CurAddr` is upstream's again: once the peer has been sent a data packet or a CLI ping it shows the best address while that is trusted, and past its trust only if the peer has no DERP home. A `Conn.Rebind` or `Conn.SetPreferredPort` whose IPv4 bind fails resets the endpoint states before it returns (upstream returns first): each endpoint publishes its clear and moves its freshness boundary to the rebind (also inside an open recovery episode, which otherwise keeps its own boundary), so a pong the closed socket already read cannot renew the path. | `TestDirectPathRecoveryNewEndpoint`, `TestDirectPathValidatedRunsInsideThePongHandler`, `TestDirectPathPublishesEveryTrustedPong`, `TestDirectPathPublishesNothingForANewEndpoint`, `TestDirectPathPublishesEachClear`, `TestDirectPathRemovedEndpointStaysQuiet`, `TestDirectPathNewEndpointAfterAClearPublishesNothing`, `TestDirectPathRelayTakeoverPublishesAClear`, `TestDirectPathDeletionWithoutRecoveryPublishesAClear`, `TestDirectPathFailedBindRebindClearsAndRejectsOldPongs`, `TestDirectPathEveryWriteSiteIsCovered`, `TestDirectPathRecoveryStatusKeepsTheTrustedPath`, `TestDirectPathRecoveryAnnouncesEndpoints`, `TestDirectPathRecoveryLiveness`, `TestDirectPathRecoverySilenceWindow`, `TestDirectPathRecoveryCandidateSwitch`, `TestDirectPathRecoveryPeerRelayKeepsTrust`, `TestDirectPathRecoveryLateReplies`, `TestDirectPathRecoveryTimeoutGuard`, `TestDirectPathRecoverySilentRemap`, `TestDirectPathProbeStaleHeartbeat`, `TestDirectPathProbeRetirement`, `TestDirectPathProbeSurvivesDiscoKeyChange`, `TestDirectPathProbeResumesWhenReenabled`, `TestDirectPathProbeDisabledHeartbeats`, `TestDirectPathProbeReplacedSilenceTimer`, `TestDirectPathProbeCadence`, `TestDirectPathProbeBackoff`, `TestDirectPathProbeCallMeMaybeUnderData`, `TestDirectPathProbePeerRelayHeartbeat`, `TestDirectPathProbeLateReplyHorizon`, `TestDirectPathProgress`, `TestDirectPathProgressRelayedOverlap`, `TestDirectPathProgressLateTimeout`, `TestDirectPathProgressAfterDiscoKeyChange`, `TestDirectPathProgressRealClock` |
| T9 | Fixes | Shunpike reads every QUIC packet through one bind's receive functions, so a stale receive function would take the live bind's packets. | End each bind Open's UDP receive lifetime before Close closes sockets. All receive functions of one Open share its lifetime. Coordinate each socket snapshot and replacement retry with that lifetime; reopening leaves old receive functions closed. Preserve open-bind retries and DERP sentinel draining. | `TestBindReceiveLifetime` |
| T10 | Fixes | Shunpike announces its configured endpoints through `SetStaticEndpoints` while magicsock refreshes its endpoint list, and the refresh read the static endpoints without the lock that guards them. | `determineEndpoints` copies the static endpoints under the connection lock and ranges over the copy. Entries still join as explicitly configured endpoints at the same position in the list. | `TestStaticEndpointsDuringEndpointRefresh` (run with `-race`) |
| T11 | Fixes | Upstream mirrors a batch to DERP when any packet passes `device.PacketIsRetry`, which reads one bit, bit 31 of the first word. In a QUIC short-header packet that bit is part of the connection ID, so QUIC data on a direct path was also mirrored to DERP, where relayed data is refused and counted as suppressed. | Count a packet as a handshake retry only when its message type, the first word without the retry bit, is a handshake initiation or response. WireGuard handshake retries are still mirrored; a QUIC packet never matches, because its fixed bit makes the type at least `0x40`. | `TestForcedMirrorIgnoresQUICPackets`, `TestHandshakeRetryDetection` |
| T12 | Android local network | Android denies an app sends to the local network until the user grants a permission, and reports it as `EPERM` on the send. Upstream reads every `EPERM` as a socket that a rebind heals, so each denied discovery ping would rebind the socket and re-run STUN, which resets the paths that work. | On Android only (`local_network.go`; everywhere else `EPERM` keeps its upstream meaning), a send that fails with `EPERM` to a local-network address sets a flag, readable through `LocalSendDenied()`, and does not rebind. A local-network address is private IPv4, in `100.64.0.0/10`, unique local, link-local unicast, or IPv6 inside a prefix of an interface that the network monitor lists as up and that is neither loopback nor a VPN's (point-to-point, or named `tun`, `ppp` or `ipsec`). An app on Android must supply that interface list, as `netmon.RegisterInterfaceGetter` allows. magicsock reads the list the network monitor last stored, so a program whose networks change runs the monitor and calls `Monitor.InjectEvent` after its list changes; a monitor from `netmon.NewStatic` keeps the list it was built with. While the flag is set, magicsock sends no discovery ping to a direct candidate of that kind. `Rebind` and `ClearLocalSendDenied()` clear it and end its generation: a send that began before the clear cannot set the flag afterwards. A timeout, any other error and any other address never set it. The denial is reported even while netcheck says IPv4 or IPv6 is missing (`noV4`, `noV6`), which otherwise swallows every failed send as a lost packet; every other swallowed error stays swallowed. | `TestLocalSendDeniedIsSetOnlyByPermissionDenialToALocalAddress`, `TestSendUDPRecordsADenialAndSkipsTheRebind`, `TestLocalSendDenialDoesNotRebind`, `TestPermissionDenialOffAndroidKeepsTheUpstreamRebind`, `TestDenialFromASendPausedAcrossAClearDoesNotLand`, `TestLocalSendDeniedSkipsLocalCandidatesUntilCleared`, `TestRebindClearsLocalSendDenied`, `TestLocalSendDenialIsNotSwallowedByNoV4OrNoV6` (they turn the Android rule on with the Conn's `gatesLocalNetwork`, so they run on any host) |
| T13 | Fixes | Upstream rebinds the socket at each endpoint update when the last netcheck reported `IPv4CanSend` false, on the reading that a send failed. A netcheck that sent no IPv4 probe also reports false: a shunpike engine with no STUN servers configured disables STUN on every DERP node (`STUNPort: -1`), so it rebound about once a minute and on every link change, clearing the local network denial flag (T12) and resetting endpoint state each time. | `netcheck.Report` carries `IPv4SendAttempted`, set when an IPv4 STUN probe is handed to `SendPacket`. magicsock sets `noV4Send` only when that probe was attempted and `IPv4CanSend` is false, so a failed send still rebinds as upstream does and a netcheck with no probe does not. | `TestNoV4SendIsNotSetWhenNoProbeWasSent`, `TestNoV4SendIsSetByAFailedProbe` |
| T14 | GSO trains | Shunpike's QUIC sender hands the bind a paced train of datagrams in one buffer. `Send` takes one buffer per datagram, so the caller copies the train apart, and `WriteBatchTo` then puts it back together as one scatter-gather message with one iovec per datagram. | `Conn.SendSegments(b, size, ep)` takes the train. On a direct UDP address, through a socket that implements `batching.SegmentWriter` and has UDP GSO on, it sends one message with one iovec and one `UDP_SEGMENT` control message, and copies nothing. Every other path takes the datagrams in separate buffers as `Send` does: DERP, a peer-relay address (it needs a Geneve header ahead of each datagram), a socket without UDP GSO, the sentinel-tail workaround, and a train too long for one message. A write the kernel refuses for UDP GSO disables it and sends the datagrams one by one, as `WriteBatchTo` does. Datagrams that leave one by one go in batches of at most `batching.MaximumWriteBatchSize`, whatever the train holds. When a rebind replaces the socket during a send, only the batch whose write failed is written again on the new socket, as upstream does with its one batch: not the batches before it, and not datagrams that left while the socket turned UDP GSO off. A train the kernel calls invalid (`EINVAL`, what a kernel without the fix for oversized trains answers where a datagram exceeds the path's size) also goes out one datagram at a time, so the caller gets `EMSGSIZE`, and UDP GSO stays on. `WriteBatchTo` passes that `EINVAL` through, for a declined train too. Counters, endpoint bookkeeping and the rebind on a send error are `Send`'s. | `TestBindIsATrainSender`, `TestSendSegmentsDirectUDPIsOneTrain`, `TestSendSegmentsSocketDecliningATrainGetsSeparateDatagrams`, `TestSendSegmentsDERPGetsSeparateDatagrams`, `TestSendSegmentsPeerRelayGetsGeneveDatagrams`, `TestSendSegmentsLongerThanABatch`, `TestSendSegmentsRebindResendsOnlyWhatDidNotLeave`, `TestWriteSegmentsToUsesTheBatchingSocket`, `Test_linuxBatchingConn_WriteSegmentsTo_oneMessage`, `Test_linuxBatchingConn_WriteSegmentsTo_declines`, `Test_linuxBatchingConn_WriteSegmentsTo_gsoDisabledRetry`, `Test_linuxBatchingConn_WriteSegmentsTo_loopback`, `Test_linuxBatchingConn_everyKernelAnswer` |
| T15 | Fixes | magicsock asks `envknob.AssumeNetworkUp` on every send, and the answer cost an `os.Getenv`. | Register the knob once with `RegisterBool`. `Setenv` still updates it; a change that bypasses `Setenv` after start-up is not seen, as for every other registered knob. | `TestAssumeNetworkUpIsReadOnce` |
| T16 | DERP | Shunpike reports, per peer, how many data packets went by relay, so an application can tell a direct-only transfer from one that partly relayed. | `Options.RelayedDataSent`, when set, is called with the peer's key once for each non-disco DERP data packet that `sendAddr` queues to a DERP writer. It is not called for a copy `RelayedDataAllowed` refused, a region with no writer, a send dropped after three full-queue attempts, a closed connection, disco, or direct UDP. A queued packet can still be evicted by a later send or dropped by the relay. Nil keeps upstream behavior. The callback runs on the send path and must not block or call the `Conn`. | `TestRelayedDataSentPerPeer` |
| T17 | Fixes | A node bound to no fixed port gets different IPv4 and IPv6 ports, and upstream `v1.106.7` advertises its local IPv6 addresses with the IPv4 port, so without IPv6 STUN no direct IPv6 path forms. | Upstream commits `3e30a85a1` and `582bd7022`, with their tests. Local IPv4 addresses carry `pconn4`'s port and IPv6 addresses `pconn6`'s; a family with no socket is left out. The base keeps its cloud-address block, which takes the upstream port pairing inside a `cloudInfo` nil check. Drop this patch when `Base:` contains both commits. | `TestLocalEndpointAddrPorts`, `TestDetermineEndpointsLocalPorts` |
| T18 | Fixes | `Conn.AddNetcheckReportForTest` looped forever when the report was not newer than the stored one. | Keep the stored report and return. | `TestAddNetcheckReportForTestKeepsANewerReport` |
| T19 | Fixes | Upstream queues discovery messages and relayed data for a relay region together, 32 deep, and drops the oldest when the queue is full. A host that changes address announces it to every active peer at once, so with more than 32 of them, or with data queued behind them, announcements were lost and the direct path waited for the next one. | Discovery messages have their own queue per region connection, 256 deep, about 24 KiB. The writer picks between the two queues at random, as the relay server does, so neither starves the other. Each queue drops only its own oldest. | `TestStalledRelayWriterKeepsDiscovery` |
| T20 | Fixes | Upstream `v1.106.7` logs a change of home DERP region with a second read of the region, made without the connection lock that guards it, while another pick can be writing it. | Upstream commit `01e1edc07`: the log line prints the region already read under the lock. Its argument line is wrapped to the fork's line limit. Drop this patch when `Base:` contains the commit. | None. The race detector reports the read when a network report and `ForceSetNearestDERP` pick a region together. |
| T21 | Fixes | A STUN server that answers a probe and its retransmit sends two equal replies, so upstream reports that the NAT mapping does not vary by destination when only one destination has answered. | `netcheck.Report.MappingVariesByDestIP` becomes false only when equal IPv4 replies answer probes sent to different destination IP addresses; two ports on one address are one destination. Two replies that differ still set it true at once. It stays unset until then, and netcheck counts another IPv4 probe as useful while it is unset; the report time limits are unchanged. | `TestMappingVariesByDestIPNeedsTwoDestinations` |
| T22 | Fixes | A WebSocket close handshake first reads the rest of the frame in progress, with no deadline. Upstream's `wsconn.NetConn` answers a message of the wrong type with that handshake, so a peer that sends part of such a frame and goes silent holds `Read`, and a server that waits for its handlers cannot stop until the peer closes. | `wsconn.NetConn` drops the connection with `CloseNow` when it reads a message of the wrong type. The peer receives no close status, where upstream sends 1003 (unsupported data). | `TestReadDropsHalfSentFrameOfWrongType` |

T3 (ECN), T4 (UDP buffer sizing) and T6 (patch-level constants) are not part
of this fork. Upstream's UDP buffer settings stay in place. This fork adds no
environment-variable reads or research counters.

## Commit Layout

Each line holds one commit per unit on its own upstream base, named in
`Base:`, in this order:

1. ci: `.github/workflows/fork-ci.yml` and `.golangci-fork.yml` only.
2. DERP: T1, T5 and T16.
3. UDP path: T2, T7 and T8.
4. Android local network: T12.
5. GSO trains: T14. It follows Android local network because it calls that
   unit's denial generation and rebind helpers.
6. Fixes: T9, T10, T11, T13, T15, T17, T18, T19, T20, T21 and T22, the changes
   every caller gets.
7. docs: this file only.

Only the ci commit changes `fork-ci.yml` and `.golangci-fork.yml`, and only
the docs commit changes this file. A change folds into the unit that owns its
behavior, with its tests (`git commit --fixup=<unit commit>`, then
`git rebase -i --autosquash <base commit>`); it does not land as a commit of its
own. A change that touches a package fork CI does not test adds that package to
`fork-ci.yml` in the ci commit. `main` is pushed only by the push in Lines,
after its preflight shows that every published tag is unchanged on the remote.
The push keeps an untagged earlier tip on a kept branch. `main` gets a signed
tag only when a shunpike tag depends on its commit. Published tags and kept
branches never move or go away.

## Lines

`main` carries the Commit Layout units on an upstream release and is the only
line that gets tags and that shunpike pins. `next` carries the same units on an
upstream `main` commit. It stays in the maintainer's checkout, is never pushed
or pinned, and reaches builds only as a module tree. Each line's docs commit
names its own base in `Base:`.

`next` moves before fork work that needs current upstream, before `main` takes
a new minor (to that minor's branch point, never past it), and on request.
`main` moves when an upstream release is selected for shunpike.

If a fix that shunpike needs is on upstream `main`, passed its checks on `next`,
and no upstream release carries it 15 days later, `main` may move onto an
upstream `main` commit. shunpike then pins it as a pseudo-version with no fork
tag, and `Base:` names `main` and the commit. `main` returns to a release base,
and to tags, with the first upstream release that carries the fix; that move
replays a copy of `next` onto the release.

Before a move, compare the lines and port or mark each difference:

    git range-diff <main base>..main <next base>..next

A move replays only the units, named by the old base commit:

    git rebase --onto <new base> <old base commit> <copy>

After it, `git range-diff` the result against the old `main` and against its
source.

Before pushing `main`, check that every local `v*-shunpike.*` tag is on the
remote unchanged and whether the old tip is tagged:

    git fetch origin --no-tags
    diff <(git for-each-ref --format='%(objectname) %(refname)' 'refs/tags/v*-shunpike.*' | sort) \
         <(git ls-remote --tags origin | grep -E 'refs/tags/v[^^]*-shunpike\.[0-9]+$' | awk '{print $1, $2}' | sort)
    git tag --points-at <old tip> 'v*-shunpike.*'

Push with an untagged old tip on a kept branch, in one atomic push; leave out
the kept refspec when the old tip is tagged:

    git push --atomic --no-follow-tags --force-with-lease=refs/heads/main:<old tip> origin <old tip>:refs/heads/kept/<old tip 8 hex> <new tip>:refs/heads/main

Before tagging a commit, check its base:

    git merge-base --is-ancestor <release commit> <commit> && test "$(git rev-list --count <release commit>..<commit>)" = 7

Tag with `git tag -s` and push the tag alone:

    git push --no-follow-tags origin refs/tags/<tag>

## Dependencies

The fork uses upstream `github.com/tailscale/wireguard-go`
`v0.0.0-20261204003109-5d2f71d36889`, commit
`5d2f71d368893e2a40c8e58ebedce5ebc42d0d00`. It carries no wireguard-go
replacement.

## Checks

Fork CI lints only the lines this fork changes, with upstream's `.golangci.yml`
and with `.golangci-fork.yml`, shunpike's lint policy copied unchanged, and runs
`checklocks` on `./envknob`. Each lint runs
`golangci-lint run --new-from-rev=<Base commit>` on the patched packages, after
checking that the `Base:` commit is an ancestor of `HEAD`; on `main` and on
tags, exactly seven commits sit above it.

Run the named tests with `go test` in `./wgengine/magicsock`,
`./net/batching`, `./net/netcheck`, `./net/wsconn`, `./envknob` and
`./derp/derphttp`. The DF test requires Linux and real UDP sockets; the
signaling tests use in-memory pipes. The upstream suite, `go vet ./...` and
`go build ./...` remain release checks.

## License

The upstream BSD-3-Clause license and copyright notices remain in place.
