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
- `v1.106.1-shunpike.4` is the first tag on the earlier seven-commit area
  layout, which regroups all of these patches and adds T14 and T15.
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
- `v1.106.7-shunpike.1` is the first tag on Tailscale `v1.106.7`. It carries the earlier seven-commit area layout, with fork CI linting the fork's own lines, lint fixes that leave behavior unchanged, and T16 in the DERP commit.
- `v1.106.7-shunpike.2` replaces the T8 revalidation of new peer endpoints and the status and publication hold with a 2.5 s silence window, and adds refresh-only matching of late replies and the obsolete-timeout guard.
- `v1.106.7-shunpike.3` is `v1.106.7-shunpike.2` with lint and test cleanups that leave behavior unchanged.
- `v1.106.7-shunpike.4` adds T17 to T24 (with `./net/wsconn/...` in fork CI)
  and changes T8, T12 and T14. T17 to T22, and T8's single-heartbeat-timer
  guard, change behavior for all callers; T12 is Android only. T14's rebind
  fix also applies to ordinary `Send`. `SendSegments`, T23, T24 and the rest
  of T8 are opt-in.
- `main` is pushed together with its signed tag when shunpike will pin it.

## Patch Inventory

Transport policy changes are opt-in. Default `magicsock.Options` and a
`derphttp.Client` without `StreamDial` retain upstream transport policy.
T9, T10, T11, T13, T15, T17, T18, T19, T20, T21, T22 and T25 change behavior for all
callers: T9 fixes the bind receive shutdown contract, T10 the static-endpoint
read, T11 the DERP mirror of handshake retries, T13 the rebind on a netcheck send
error, T15 reads the assume-network-up knob once, T17 the port of local IPv6
endpoints, T18 a test helper, T19 the queueing of discovery messages for a relay,
T20 an unlocked read of the home region, T21 the netcheck mapping verdict, T22
how `net/wsconn` closes on a message of the wrong type, and T25 whether it
misses a deadline that passes as a call starts. T5 does so in one
respect: a connect whose watchdog has fired fails, over TCP too. T8 does so in
one respect: a peer never has two heartbeat timers. T14 also keeps ordinary
`Send` from repeating a batch on a new socket after a successful retry without
UDP GSO. T12 changes behavior on Android only.

Each patch lives in one commit of Commit Layout below.

| Patch | Commit | Why | Intent | Tests |
|---|---|---|---|---|
| T1 | relayed data per peer | Shunpike keeps data on direct paths and denies relayed data unless the application permits the peer. | Decide each non-disco DERP data send with `Options.RelayedDataAllowed`; nil permits upstream traffic. Count refused copies through `DERPDataSuppressed()`. Disco and direct UDP stay independent. | `TestRelayedDataAllowedPerPeer`, `relayqueue_formal_test.go` |
| T2 | socket and address options | QUIC path MTU probes must not be fragmented, and shunpike keeps path MTU discovery off unless magicsock reports DF. | Apply `Options.QUICDontFragment` before exposing each UDP socket, including rebinds and every socket of a multi-socket group; report the contract with `SupportsDF()`. | `TestQUICDontFragmentOnRebind` (Linux) |
| T5 | signaling streams | Shunpike's signaling service serves DERP over a WebSocket whose credentials the embedding application supplies. | Dial authenticated DERP streams through `Client.StreamDial` and `Options.SignalingRegions`. Own streams through handshake failure, cancellation and Close; use the connect watchdog. A connect whose watchdog has fired fails, over a stream or over TCP. `StreamDial` requires a stream whose Close does not wait for its peer. A region with no nodes returns an error instead of panicking. | `TestStreamDialEveryConnect`, `TestSignalingRegionDial`, `TestConnectFailsAfterWatchdog`, `stream_formal_test.go` (`derp/derphttp`) |
| T7 | socket and address options | Shunpike's coordination protocol accepts at most 64 endpoints per registration or host, and registrations and CallMeMaybe messages should carry the same ones. | Cap CallMeMaybe endpoints only when `MaxCallMeMaybeEndpoints` is positive. Export `CapEndpoints` for the same registration selection: STUN, port-mapped and explicitly configured addresses, IPv4, then IPv6, with stable order in each group. | `TestCallMeMaybeEndpointCap`, `TestCapEndpointsOrder`, `TestCapEndpointsKeepsExplicitConfFirst`, `TestCapEndpointsPartition` |
| T8 | direct path recovery | With relayed data denied, a lost direct path stops data, so shunpike needs the path back quickly and a signal to probe its QUIC connections when it is. A path behind a deep queue answers late, not never, so a fixed round-trip deadline would withdraw a path that still works. A queue can also delay pongs past any window while the peer keeps acknowledging data, which shows that the path works. A firewall or NAT that drops unsolicited pings may open only after the peer pings first, and waiting out the whole silence window when another direct address already answers adds avoidable pause. | Opt in with `Options.DirectPathRecovery` to keep a direct path while it answers and to recover it quickly when it does not. A direct best address is trusted until `directPathSilenceWindow` (2.5 s) after its last accepted direct pong, or after the receipt of the last pair accepted from `Options.DirectPathProgress`, never past upstream's 6.5 s trust bound, whatever the path's round trip: a direct pong or an accepted pair renews the window (received data by itself does not). The package probes each peer itself, on one timer per peer, for as long as the peer stays in the network map, so the caller needs no probe of its own; each delay is drawn within a fifth of its nominal value. A peer has recent data if a packet was sent to it in the last 5 s. A trusted path is pinged every 250 ms with recent data and every 500 ms without, and every 150 ms once it has had no pong for that cadence plus 250 ms. A probed peer's trusted direct path counts as silent once neither a pong nor an accepted progress pair has answered on it for its cadence plus 250 ms. With no trusted direct path every candidate is pinged, every 500 ms with recent data and otherwise at delays that double from 500 ms to 5 s; the peer is asked to call back with the first of those pings and again with the first one 5 s or more after it was last asked. A new direct UDP disco ping from a known address gets a ping back to that address at once, for a peer that may be probed, while there is no trusted direct path or the trusted one is silent. Pings back to an address are limited to one every 500 ms, including a newly learned address's immediate ping; only an earlier ping back paces them, and a rebind, a failed data send to the address, or its removal and return starts that spacing over. A backed-off delay returns to 500 ms when a full network map update brings a new endpoint or disco key, on a rebind, on a CallMeMaybe or a new direct disco ping from the peer, and when heartbeats are enabled again. A trusted UDP peer relay path keeps being pinged while no direct path is trusted. UDP path lifetime probing never starts under `DirectPathRecovery`. A peer whose heartbeats are disabled, an expired peer, a WireGuard-only peer and a removed peer have no probe timer, so a direct path to a peer with heartbeats disabled lapses unless something else pings it. No peer has a probe timer while the connection has no private key; once it has a key again, every peer that may be probed is probed with no further event. Arming the heartbeat timer always stops the one before it, with and without `DirectPathRecovery`, so a peer never has two. A peer-relay best address keeps upstream's 6.5 s trust. `onSilenceExpiry` is the only function that ends a window because of silence (a pong or an accepted pair replaces the window; a clear, a rebind or a relay takeover stops it). It moves the freshness boundary to the deadline and publishes the clear; for a peer that may be probed it then pings every candidate at once, and for one with recent data it also starts `ReSTUN`. Without `DirectPathRecovery` an expired trust publishes nothing on its own; the next mutator publishes the clear. A new peer endpoint (network map or incoming direct ping, if the peer may be probed, or CallMeMaybe, which pings every address of the peer) is pinged without disturbing the path in use: no hold, no recovery episode and no publication. A candidate that is not `betterAddr` takes over once the path in use is untrusted, or when it is another direct address answering a ping sent once a probed peer's trusted direct path was silent and that path has not answered since; silence uses the cadence that held when the ping left. With `Options.DirectPathProgress` set, that silent-path takeover waits for a call made since the path went silent to return without a pair that ends the silence: the best such reply is kept, and the switch follows the return if still due (with trust and the silence window measured from the reply's arrival time); while no such call returns, the held reply switches nothing and an unanswered path lapses at 2.5 s. A `betterAddr` reply still takes over at once. A local rebind opens a recovery episode with one freshness boundary and rejects stale pongs for path selection. A reply under 5.0 s old matches its ping as upstream. From 5.0 s up to, not including, 15 s it is late: it only renews the window of the direct best address it came over, and only for a heartbeat or CLI ping sent after the episode began and during the address's current tenure (`bestAddrSince`); it runs no callback or switch, and a late reply to any other ping (discovery, UDP lifetime) does not renew the path. From 15 s on it matches nothing and has none of a pong's effects. Under recovery the timeout of a ping sent before the best address was last confirmed, by a pong or an accepted pair, leaves that address for the recovery that is running. `Options.DirectPathProgress`, if set, keeps a trusted path whose pongs are late: for a peer that may be probed, and only while its trusted direct path has had no pong for its cadence plus 250 ms, the package calls it with no lock held for the send and receipt times of the newest packet the caller sent on that path and had acknowledged. It is called once per probe tick and on its own goroutine at each wake event (a direct disco ping from an unknown address, or from a known one while the path is silent; a CallMeMaybe; a network map update with a new endpoint or disco key; and heartbeats enabled again); event-triggered calls do not overlap for a peer (events arriving during one trigger one more call if the condition still holds), but the callback must be safe for concurrent calls and not block for long, and a call can outlast the peer's removal or `Close`. Both times need `time.Now`'s monotonic reading. An accepted pair extends an open window to 2.5 s after the receipt time and the trust bound to 6.5 s after it. It never opens a window, changes the address, moves `bestAddrAt` or restores an untrusted path, so the path is pinged every 150 ms until a pong. A pair is accepted only if its packet was sent less than 15 s ago, during the address's current tenure, after the current recovery episode began and after the last packet to or from the peer that used another route (another address, a peer relay or DERP), and if it moves the end of the window later. Under recovery a disco key change of a peer that has a best address moves the freshness boundary to the change, so nothing sent before it counts; until a pong, for up to 5 s, that peer then counts as in recovery, so a change of the local endpoints in that time also sends it a CallMeMaybe. The caller must report only what the peer could not have produced without receiving the packet. Two limits apply: a lazy endpoint's `FromPeer` maps a WireGuard packet from an unknown source to the peer without marking another route, and a QUIC transport with 0-RTT enabled can report a 0-RTT packet it had declared lost as acknowledged by a later 1-RTT acknowledgment. Announce changed local endpoints to data-active peers and peers in the first 5 s of recovery. Publish the peer's direct path through `Options.DirectPathFunc`, once at the end of each change to it, synchronously with the endpoint lock held (and the Conn lock where the caller holds it): each trusted direct pong for the best address (`Changed` true for a first validation or a switch, false for a refresh), each accepted progress pair (`Changed` false, `FromProgress` set) and each clear (a disco key change, a cleared best address, revalidation, rebind, ping timeout, send error, silence loss, the peer's removal). The value carries the address, the disco key it was validated under, the round-trip time of the reply behind it (`Latency`, zero on a clear and on an accepted pair) and `ValidUntil`, the end of the silence window clipped to the trust bound; `Hold` is never set. A removed endpoint publishes nothing after its removal clear. The function must be cheap, must not block and must not call back into the Conn. A CallMeMaybe omission clears both advertisement marks and keeps the current best address; recovery never deletes the best address, and ping timeouts still clear a dead path. Shunpike classifies a direct path from the published value; `PeerStatus.CurAddr` is upstream's again: once the peer has been sent a data packet or a CLI ping it shows the best address while that is trusted, and past its trust only if the peer has no DERP home. A `Conn.Rebind` or `Conn.SetPreferredPort` whose IPv4 bind fails resets the endpoint states before it returns (upstream returns first): each endpoint publishes its clear and moves its freshness boundary to the rebind (also inside an open recovery episode, which otherwise keeps its own boundary), so a pong the closed socket already read cannot renew the path. | `TestDirectPathRecoveryNewEndpoint`, `TestDirectPathValidatedRunsInsideThePongHandler`, `TestDirectPathPublishesEveryTrustedPong`, `TestDirectPathPublishesNothingForANewEndpoint`, `TestDirectPathPublishesEachClear`, `TestDirectPathRemovedEndpointStaysQuiet`, `TestDirectPathNewEndpointAfterAClearPublishesNothing`, `TestDirectPathRelayTakeoverPublishesAClear`, `TestDirectPathDeletionWithoutRecoveryPublishesAClear`, `TestDirectPathFailedBindRebindClearsAndRejectsOldPongs`, `TestDirectPathEveryWriteSiteIsCovered`, `TestDirectPathRecoveryStatusKeepsTheTrustedPath`, `TestDirectPathRecoveryAnnouncesEndpoints`, `TestDirectPathRecoveryLiveness`, `TestDirectPathRecoverySilenceWindow`, `TestDirectPathRecoveryCandidateSwitch`, `TestDirectPathRecoveryPeerRelayKeepsTrust`, `TestDirectPathRecoveryLateReplies`, `TestDirectPathRecoveryTimeoutGuard`, `TestDirectPathRecoverySilentRemap`, `TestDirectPathProbeStaleHeartbeat`, `TestDirectPathProbeRetirement`, `TestDirectPathProbeSurvivesDiscoKeyChange`, `TestDirectPathProbeResumesWhenReenabled`, `TestDirectPathProbeDisabledHeartbeats`, `TestDirectPathProbeReplacedSilenceTimer`, `TestDirectPathProbeCadence`, `TestDirectPathProbeBackoff`, `TestDirectPathProbeCallMeMaybeUnderData`, `TestDirectPathProbePeerRelayHeartbeat`, `TestDirectPathProbeLateReplyHorizon`, `TestDirectPathProbePingBack`, `TestDirectPathProgress`, `TestDirectPathProgressRelayedOverlap`, `TestDirectPathProgressLateTimeout`, `TestDirectPathProgressAfterDiscoKeyChange`, `TestDirectPathProgressRealClock`, `heldpong_formal_test.go`, `recovery_formal_test.go` |
| T9 | closed bind | Shunpike reads every QUIC packet through one bind's receive functions, so a stale receive function would take the live bind's packets. | End each bind Open's UDP receive lifetime before Close closes sockets. All receive functions of one Open share its lifetime. Coordinate each socket snapshot and replacement retry with that lifetime; reopening leaves old receive functions closed. Preserve open-bind retries and DERP sentinel draining. | `TestBindReceiveLifetime`, `receive_formal_test.go` |
| T10 | network check and local address fixes | Shunpike announces its configured endpoints through `SetStaticEndpoints` while magicsock refreshes its endpoint list, and the refresh read the static endpoints without the lock that guards them. | `determineEndpoints` copies the static endpoints under the connection lock and ranges over the copy. Entries still join as explicitly configured endpoints at the same position in the list. A `checklocks` mark makes the connection lock the guard of `staticEndpoints`. | `TestStaticEndpointsDuringEndpointRefresh` (run with `-race`); `checklocks` rejects a read of `staticEndpoints` without the lock |
| T11 | relay and send path fixes | Upstream mirrors a batch to DERP when any packet passes `device.PacketIsRetry`, which reads one bit, bit 31 of the first word. In a QUIC short-header packet that bit is part of the connection ID, so QUIC data on a direct path was also mirrored to DERP, where relayed data is refused and counted as suppressed. | Count a packet as a handshake retry only when its message type, the first word without the retry bit, is a handshake initiation or response. WireGuard handshake retries are still mirrored; a QUIC packet never matches, because its fixed bit makes the type at least `0x40`. | `TestForcedMirrorIgnoresQUICPackets`, `TestHandshakeRetryDetection`, `TestHandshakeRetryPartition` |
| T12 | android permission | Android denies an app sends to the local network until the user grants a permission, and reports it as `EPERM` on the send. Upstream reads every `EPERM` as a socket that a rebind heals, so each denied discovery ping would rebind the socket and re-run STUN, which resets the paths that work. | On Android only (`local_network.go`; everywhere else `EPERM` keeps its upstream meaning), a send that fails with `EPERM` to a local-network address sets a flag, readable through `LocalSendDenied()`, and does not rebind. A local-network address is private IPv4, in `100.64.0.0/10`, unique local, link-local unicast, or IPv6 inside a prefix of an interface that the network monitor lists as up and that is neither loopback nor a VPN's (point-to-point, or named `tun`, `ppp` or `ipsec`). An app on Android must supply that interface list, as `netmon.RegisterInterfaceGetter` allows. magicsock reads the list the network monitor last stored, so a program whose networks change runs the monitor and calls `Monitor.InjectEvent` after its list changes; a monitor from `netmon.NewStatic` keeps the list it was built with. While the flag is set, magicsock sends no discovery ping to a direct candidate of that kind. `Rebind` and `ClearLocalSendDenied()` clear it and end its generation: a send that began before the clear cannot set the flag afterwards. A timeout, any other error and any other address never set it. The denial is reported even while netcheck says IPv4 or IPv6 is missing (`noV4`, `noV6`), which otherwise swallows every failed send as a lost packet; every other swallowed error stays swallowed. | `TestLocalSendDeniedIsSetOnlyByPermissionDenialToALocalAddress`, `TestSendUDPRecordsADenialAndSkipsTheRebind`, `TestLocalSendDenialDoesNotRebind`, `TestPermissionDenialOffAndroidKeepsTheUpstreamRebind`, `TestDenialFromASendPausedAcrossAClearDoesNotLand`, `TestLocalSendDeniedSkipsLocalCandidatesUntilCleared`, `TestRebindClearsLocalSendDenied`, `TestLocalSendDenialIsNotSwallowedByNoV4OrNoV6` (they turn the Android rule on with the Conn's `gatesLocalNetwork`, so they run on any host), `send_formal_test.go` |
| T13 | network check and local address fixes | Upstream rebinds the socket at each endpoint update when the last netcheck reported `IPv4CanSend` false, on the reading that a send failed. A netcheck that sent no IPv4 probe also reports false: a shunpike engine with no STUN servers configured disables STUN on every DERP node (`STUNPort: -1`), so it rebound about once a minute and on every link change, clearing the local network denial flag (T12) and resetting endpoint state each time. | `netcheck.Report` carries `IPv4SendAttempted`, set when an IPv4 STUN probe is handed to `SendPacket`. magicsock sets `noV4Send` only when that probe was attempted and `IPv4CanSend` is false, so a failed send still rebinds as upstream does and a netcheck with no probe does not. | `TestNoV4SendIsNotSetWhenNoProbeWasSent`, `TestNoV4SendIsSetByAFailedProbe`, `netcheck_explore_test.go` (`net/netcheck` and `wgengine/magicsock`) |
| T14 | packet trains | Shunpike's QUIC sender hands the bind a paced train of datagrams in one buffer. `Send` takes one buffer per datagram, so the caller copies the train apart, and `WriteBatchTo` then puts it back together as one scatter-gather message with one iovec per datagram. | `Conn.SendSegments(b, size, ep)` takes the train. On a direct UDP address, through a socket that implements `batching.SegmentWriter` and has UDP GSO on, it sends one message with one iovec and one `UDP_SEGMENT` control message, and copies nothing. Every other path takes the datagrams in separate buffers as `Send` does: DERP, a peer-relay address (it needs a Geneve header ahead of each datagram), a socket without UDP GSO, the sentinel-tail workaround, and a train too long for one message. A write the kernel refuses for UDP GSO disables it and sends the datagrams one by one, as `WriteBatchTo` does. Datagrams that leave one by one go in batches of at most `batching.MaximumWriteBatchSize`, whatever the train holds. When a rebind replaces the socket during a send, only the batch whose write failed is written again on the new socket, as upstream does with its one batch: not the batches before it, and not datagrams that left while the socket turned UDP GSO off. A train the kernel calls invalid (`EINVAL`, what a kernel without the fix for oversized trains answers where a datagram exceeds the path's size) also goes out one datagram at a time, so the caller gets `EMSGSIZE`, and UDP GSO stays on. `WriteBatchTo` passes that `EINVAL` through, for a declined train too. Counters, endpoint bookkeeping and the rebind on a send error are `Send`'s. | `TestBindIsATrainSender`, `TestSendSegmentsDirectUDPIsOneTrain`, `TestSendSegmentsSocketDecliningATrainGetsSeparateDatagrams`, `TestSendSegmentsDERPGetsSeparateDatagrams`, `TestSendSegmentsPeerRelayGetsGeneveDatagrams`, `TestSendSegmentsLongerThanABatch`, `TestSendSegmentsRebindResendsOnlyWhatDidNotLeave`, `TestWriteSegmentsToUsesTheBatchingSocket`, `Test_linuxBatchingConn_WriteSegmentsTo_oneMessage`, `Test_linuxBatchingConn_WriteSegmentsTo_declines`, `Test_linuxBatchingConn_WriteSegmentsTo_gsoDisabledRetry`, `Test_linuxBatchingConn_WriteSegmentsTo_loopback`, `Test_linuxBatchingConn_everyKernelAnswer`, `send_formal_test.go`, `partial_send_formal_linux_test.go` (`net/batching`) |
| T15 | relay and send path fixes | magicsock asks `envknob.AssumeNetworkUp` on every send, and the answer cost an `os.Getenv`. | Register the knob once with `RegisterBool`. `Setenv` still updates it; a change that bypasses `Setenv` after start-up is not seen, as for every other registered knob. | `TestAssumeNetworkUpIsReadOnce`, `TestAssumeNetworkUpSequences` |
| T16 | relayed data per peer | Shunpike reports, per peer, how many data packets went by relay, so an application can tell a direct-only transfer from one that partly relayed. | `Options.RelayedDataSent`, when set, is called with the peer's key once for each non-disco DERP data packet that `sendAddr` queues to a DERP writer. It is not called for a copy `RelayedDataAllowed` refused, a region with no writer, a send dropped after three full-queue attempts, a closed connection, disco, or direct UDP. A queued packet can still be evicted by a later send or dropped by the relay. Nil keeps upstream behavior. The callback runs on the send path and must not block or call the `Conn`. | `TestRelayedDataSentPerPeer`, `relayqueue_formal_test.go` |
| T17 | network check and local address fixes | A node bound to no fixed port gets different IPv4 and IPv6 ports, and upstream `v1.106.7` advertises its local IPv6 addresses with the IPv4 port, so without IPv6 STUN no direct IPv6 path forms. | Upstream commits `3e30a85a1` and `582bd7022`, with their tests. Local IPv4 addresses carry `pconn4`'s port and IPv6 addresses `pconn6`'s; a family with no socket is left out. The base keeps its cloud-address block, which takes the upstream port pairing inside a `cloudInfo` nil check. Drop this patch when `Base:` contains both commits. | `TestLocalEndpointAddrPorts`, `TestDetermineEndpointsLocalPorts`, `TestLocalEndpointAddrPortsPartition`, `TestDetermineEndpointsSocketPairPartition` |
| T18 | network check and local address fixes | `Conn.AddNetcheckReportForTest` looped forever when the report was not newer than the stored one. | Keep the stored report and return. | `TestAddNetcheckReportForTestKeepsANewerReport`, `netcheck_explore_test.go` (`wgengine/magicsock`) |
| T19 | relay and send path fixes | Upstream queues discovery messages and relayed data for a relay region together, 32 deep, and drops the oldest when the queue is full. A host that changes address announces it to every active peer at once, so with more than 32 of them, or with data queued behind them, announcements were lost and the direct path waited for the next one. | Discovery messages have their own queue per region connection, 256 deep, about 24 KiB. The writer picks between the two queues at random, as the relay server does, so neither starves the other. Each queue drops only its own oldest. | `TestStalledRelayWriterKeepsDiscovery`, `relayqueue_formal_test.go` |
| T20 | relay and send path fixes | Upstream `v1.106.7` logs a change of home DERP region with a second read of the region, made without the connection lock that guards it, while another pick can be writing it. | Upstream commit `01e1edc07`: the log line prints the region already read under the lock. Its argument line is wrapped to the fork's line limit. A `checklocks` mark makes the connection lock the guard of `myDerp`, and the helpers that read it under their caller's lock declare that lock. Drop the log line change when `Base:` contains the commit; the marks stay. | `checklocks` rejects a read of `myDerp` without the lock. The race detector also reports the log line's read when a network report and `ForceSetNearestDERP` pick a region together. |
| T21 | network check and local address fixes | A STUN server that answers a probe and its retransmit sends two equal replies, so upstream reports that the NAT mapping does not vary by destination when only one destination has answered. | `netcheck.Report.MappingVariesByDestIP` becomes false only when equal IPv4 replies answer probes sent to different destination IP addresses; two ports on one address are one destination. Two replies that differ still set it true at once. It stays unset until then, and netcheck counts another IPv4 probe as useful while it is unset; the report time limits are unchanged. | `TestMappingVariesByDestIPNeedsTwoDestinations`, `netcheck_explore_test.go` (`net/netcheck`) |
| T22 | relay and send path fixes | A WebSocket close handshake first reads the rest of the frame in progress, with no deadline. Upstream's `wsconn.NetConn` answers a message of the wrong type with that handshake, so a peer that sends part of such a frame and goes silent holds `Read`, and a server that waits for its handlers cannot stop until the peer closes. | `wsconn.NetConn` drops the connection with `CloseNow` when it reads a message of the wrong type. The peer receives no close status, where upstream sends 1003 (unsupported data). | `TestReadDropsHalfSentFrameOfWrongType`, `wsconn_formal_test.go` (`net/wsconn`) |
| T23 | socket and address options | IPv4 and IPv6 each have their own socket, so their ports can differ, and `LocalPort` reports only the IPv4 one. A caller that announces its own addresses needs the IPv6 socket's port for an IPv6 address. | `Conn.LocalPort6()` returns the current port of the IPv6 socket, or zero when there is none. `LocalPort` is unchanged. It reads the socket under the lock that a rebind holds across its close and bind, so it answers with the port from before the rebind or the one after it. | None here: it only returns `RebindingUDPConn.Port`. Shunpike checks it against a datagram sent to its engine's IPv6 socket. `receive_formal_test.go` covers it with the bind's other socket settings. |
| T24 | socket and address options | Shunpike cannot see from outside magicsock how much UDP receive buffer the OS actually granted to its bound sockets, which can differ from what upstream requested. | `Conn.ReceiveBufferBytes()` returns the receive buffer size the kernel reported (`SO_RCVBUF`) for the IPv4 sockets when they were last bound, or, when none has a positive value, that of the IPv6 sockets. For a multi-socket group it records the smallest positive value before batching upgrades wrap the sockets, without changing any socket buffer setting. Linux reports twice the size it makes usable for data. It returns 0 when unknown (no bound socket, after `Close`, a conn without a raw socket, or non-Unix platforms) and reads an atomic field without waiting for a rebind in progress, during which it can return 0. | `TestReceiveBufferBytesIsTheBoundSocketsGrant` (Linux), `receive_formal_test.go` |
| T25 | relay and send path fixes | A deadline's timer in upstream's `wsconn.NetConn` sets a flag and then cancels a `Read` or `Write` that is marked in progress, while the call reads the flag first and marks itself second. A deadline that passes between the two is neither seen nor canceled, and the call waits, with no deadline, until the peer, a close or another deadline ends it. Shunpike's signaling streams are such conns. | `netConn.Read` and `netConn.Write` mark themselves in progress before they read the flag, `Read` under its lock. A call refused while the timer's callback runs can now also be canceled, which leaves that direction unusable, also after a new deadline, and the caller has to close the conn; a second `Read` made after the deadline waits for the first before it reports it, and a second concurrent `Write` made after the deadline panics instead of reporting it. Drop this patch when the `Base:` release's `net/wsconn` marks a call in progress before it reads the flag. | `TestFormalCallMarksItselfBeforeItReadsItsDeadline`, `wsconn_formal_test.go` (`net/wsconn`) |

T3 (ECN), T4 (UDP buffer sizing) and T6 (patch-level constants) are not part
of this fork. Upstream's UDP buffer settings stay in place. This fork adds no
environment-variable reads or research counters.

## Commit Layout

Each line holds one commit per feature or fix (combining very small related
ones) on its own upstream base, named in `Base:`, in this order:

1. ci: `.github/workflows/fork-ci.yml` and `.golangci-fork.yml` only.
2. signaling streams: T5.
3. relayed data per peer: T1 and T16.
4. socket and address options: T2, T7, T23 and T24.
5. direct path recovery: T8.
6. android permission: T12.
7. packet trains: T14. It follows `android permission` because it calls that
   commit's denial generation and rebind helpers.
8. closed bind: T9.
9. network check and local address fixes: T10, T13, T17, T18 and T21.
10. relay and send path fixes: T11, T15, T19, T20, T22 and T25.
11. docs: this file only.

Only the ci commit changes `fork-ci.yml` and `.golangci-fork.yml`, and only
the docs commit changes this file. Keep one commit per feature or fix
(combining very small related changes), and fold a later fix to one of these
features into that feature's commit, with its tests
(`git commit --fixup=<feature commit>`, then
`git rebase -i --autosquash <base commit>`). Ask the user in a direct question
before adding a commit to the list. A change that touches a package fork CI
does not test adds that package to `fork-ci.yml` in the ci commit. Shunpike
pins only signed fork tags, never commits. `main` is pushed together with its
signed tag when shunpike will pin it, only by the push in Lines, after its
preflight shows that every published tag is unchanged on the remote. Old
versions of `main` get no branch, and published tags never move or go away.

## Lines

`main` carries the Commit Layout commits on an upstream release and is the only
line that gets tags and that shunpike pins. `next` carries the same commits on
an upstream `main` commit. It stays in the maintainer's checkout, is never pushed
or pinned, and reaches builds only as a module tree. Each line's docs commit
names its own base in `Base:`.

`next` moves before fork work that needs current upstream, before `main` takes
a new minor (to that minor's branch point, never past it), and on request.
`main` moves when an upstream release is selected for shunpike.

If a fix that shunpike needs is on upstream `main`, passed its checks on `next`,
and no upstream release carries it 15 days later, `main` may move onto an
upstream `main` commit. `Base:` then names `main` and the commit, and `main`
still gets a signed fork tag, numbered on from the last one of the upstream
release that `main` descended from. `main` returns to a release base with the
first upstream release that carries the fix; that move replays a copy of `next`
onto the release.

Before a move, compare the lines and port or mark each difference:

    git range-diff <main base>..main <next base>..next

A move replays only the fork commits, named by the old base commit:

    git rebase --onto <new base> <old base commit> <copy>

After it, `git range-diff` the result against the old `main` and against its
source.

Before tagging and pushing `main`, check that every local `v*-shunpike.*` tag
is on the remote unchanged and check the commit's base:

    git -c fetch.prune=false -c fetch.pruneTags=false fetch origin --no-tags
    diff <(git for-each-ref --format='%(objectname) %(refname)' 'refs/tags/v*-shunpike.*' | sort) \
         <(git ls-remote --tags origin | grep -E 'refs/tags/v[^^]*-shunpike\.[0-9]+$' | awk '{print $1, $2}' | sort)
    git merge-base --is-ancestor <base commit> <new tip>

Tag `<new tip>` with `git tag -s` and push `main` and the tag in one atomic
push with a lease on the old tip (old versions of `main` get no branch):

    git tag -s <tag> <new tip>
    git push --atomic --no-follow-tags --force-with-lease=refs/heads/main:<old tip> origin <new tip>:refs/heads/main refs/tags/<tag>

## Dependencies

The fork uses upstream `github.com/tailscale/wireguard-go`
`v0.0.0-20261204003109-5d2f71d36889`, commit
`5d2f71d368893e2a40c8e58ebedce5ebc42d0d00`. It carries no wireguard-go
replacement.

## Checks

Fork CI lints only the lines this fork changes, with upstream's `.golangci.yml`
and with `.golangci-fork.yml`, shunpike's lint policy copied unchanged. Each
lint runs `golangci-lint run --new-from-rev=<Base commit>` on the patched
packages, after checking that the `Base:` commit is an ancestor of `HEAD` and
that every non-deleted, non-generated changed Go file lives inside `PKGS`.

Fork CI runs `checklocks` on `./envknob` and `./wgengine/magicsock`. It fails
when code touches a marked field without its lock; in `./wgengine/magicsock`
those are `staticEndpoints` (T10) and `myDerp` (T20). It also fails on a lock or
unlock it cannot pair, and on a `sync/atomic` function call on an unmarked field.
Each `+checklocksignore` comment exempts one line that the checker reports and
that is safe, and says why. CI runs the checker with `-inferred=false`, which
drops its suggestions to mark further fields.

Shunpike's models cite files of this fork and are checked against the version
shunpike pins. The lint job reads those file names from shunpike's `main` and
prints a notice for each one that differs from the pinned version. That step
never fails the job; it prints a warning when it cannot compare.

The `*_formal_test.go` tests tie shunpike's models to this code, and the
`testdata/*_table.tla` files are tables that the tests compare with it. A test
that replays a model or records a trace for one skips unless shunpike's
`scripts/verify-formal.sh` runs it.

Run the named tests with `go test` in `./wgengine/magicsock`,
`./net/batching`, `./net/netcheck`, `./net/wsconn`, `./envknob` and
`./derp/derphttp`. The DF and receive-buffer tests require Linux and real UDP
sockets; the signaling tests use in-memory pipes and loopback TCP. The upstream
suite, `go vet ./...` and `go build ./...` remain release checks.

## License

The upstream BSD-3-Clause license and copyright notices remain in place.
