import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:sing_box/sing_box.dart';

import 'config_pipeline.dart';
import 'platform_support.dart';
import 'tcp_screen.dart';

/// The only states the one-button UI knows about.
enum MehPhase {
  /// Button shows «وصل شو».
  disconnected,

  /// Fetching subscriptions and latency-testing servers.
  searching,

  /// Tunnel is starting.
  connecting,

  /// Tunnel is up; button shows «قطع کن».
  connected,

  /// Something failed; button shows «دوباره تلاش کن».
  failed,
}

/// One subscription source with mirrors, tried in order. GitHub raw is
/// the canonical copy; jsDelivr serves the same files when raw is
/// filtered or slow.
class SubscriptionSource {
  const SubscriptionSource(this.priority, this.urls);

  final int priority;
  final List<String> urls;
}

const subscriptionSources = <SubscriptionSource>[
  // Reza's own collector (48h retention, refreshed every 30 minutes).
  SubscriptionSource(0, [
    'https://raw.githubusercontent.com/rzashakeri/v2ray-configs/main/configs/all_base64.txt',
    'https://cdn.jsdelivr.net/gh/rzashakeri/v2ray-configs@main/configs/all_base64.txt',
  ]),
  // PSG public list (the page Reza picked is a landing page; the raw
  // config.txt behind it is the actual subscription).
  SubscriptionSource(1, [
    'https://raw.githubusercontent.com/itsyebekhe/PSG/main/config.txt',
    'https://cdn.jsdelivr.net/gh/itsyebekhe/PSG@main/config.txt',
  ]),
  // Large community list; only a diverse sample is ever tested.
  SubscriptionSource(2, [
    'https://raw.githubusercontent.com/mhcfpTopic/config/main/xray_final.txt',
    'https://cdn.jsdelivr.net/gh/mhcfpTopic/config@main/xray_final.txt',
  ]),
];

/// Funnel stage 1: at most this many candidates get the cheap TCP
/// screen (128 concurrent, 1.2s timeout; UDP protocols pass through).
/// Roughly half the pool is Reza's own source + PSG, half mhcfp.
const maxScreenedServers = 600;
const stage1Concurrency = 128;
const stage1Timeout = Duration(milliseconds: 1200);

/// Funnel stage 2: at most this many survivors (history first) get a
/// real through-proxy latency test (32 concurrent, 2s timeout).
const maxTestedServers = 60;
const stage2Concurrency = 32;
const stage2Timeout = Duration(milliseconds: 2000);

/// How many of the fastest servers are handed to the core. They form a
/// sing-box `urltest` group, so if the active server dies the core
/// switches to the next-fastest by itself — that is the failover.
const maxGroupServers = 8;

/// Post-connect speed selection: a real download through the tunnel,
/// bounded per profile. A server at/above 1.5 Mbps is accepted at
/// once; otherwise the whole group is measured and the fastest wins.
/// Only a server that actually moved bytes may show «قطع کن».
const verifyMaxRuntime = Duration(seconds: 6);
const verifySettleDelay = Duration(milliseconds: 600);

/// Every connected profile failed real-traffic verification.
class _VerificationFailedException implements Exception {
  const _VerificationFailedException();
}

/// One measured download speed for one connected profile.
class _SpeedSample {
  const _SpeedSample(this.server, this.speedBps, this.latencyMs);

  final _CachedServer server;

  /// Bytes/sec; 0 means the download failed / moved nothing.
  final int speedBps;
  final int? latencyMs;
}

/// Result of a speed-selected connection.
class _ConnectOutcome {
  const _ConnectOutcome(this.server, this.speedBps, this.samples);

  /// The profile left selected (fastest / fast-enough).
  final _CachedServer server;
  final int speedBps;

  /// Every profile measured, in attempt order.
  final List<_SpeedSample> samples;
}

/// The whole group measured below the usable minimum (or dead) and
/// another candidate round exists. Carries the measurements so the
/// caller can keep the overall fastest across rounds.
class _SlowGroupException implements Exception {
  const _SlowGroupException(this.samples);

  final List<_SpeedSample> samples;

  _SpeedSample? get best {
    final index = fastestSpeedIndex([for (final s in samples) s.speedBps]);
    return index == null ? null : samples[index];
  }
}

/// The user (or dispose) cancelled while connecting/verifying.
class _StaleConnectionException implements Exception {
  const _StaleConnectionException();
}

const _cacheKey = 'meh_last_good_servers_v1';
const _cacheMaxAge = Duration(hours: 48);
const _prefetchKey = 'meh_prefetched_candidates_v1';
const _prefetchFreshAge = Duration(minutes: 30);
const _historyKey = 'meh_history_v1';

class _CachedServer {
  const _CachedServer(this.link, this.name, this.pingMs, [this.speedBps]);

  final String link;
  final String name;
  final int? pingMs;

  /// Last measured download speed (bytes/sec), when known.
  final int? speedBps;

  Map<String, dynamic> toJson() => {
    'link': link,
    'name': name,
    'pingMs': pingMs,
    'speedBps': speedBps,
  };

  static _CachedServer? fromJson(Object? json) {
    if (json is! Map) return null;
    final link = json['link'];
    if (link is! String || link.isEmpty) return null;
    return _CachedServer(
      link,
      json['name'] as String? ?? '',
      (json['pingMs'] as num?)?.toInt(),
      // Absent in pre-v2.2 cache: stays null.
      (json['speedBps'] as num?)?.toInt(),
    );
  }
}

/// Drives the whole app: one tap in, best server out.
///
/// Funnel flow: subscriptions are prefetched in the background at app
/// start; on tap the cached last-good group is tried first (instant),
/// and only if that fails does the funnel run — de-duplicate by server
/// endpoint, diverse sample of up to 1000, cheap TCP screen, then a
/// real through-proxy test of the top 60 (previously-working servers
/// first), connecting early once a clearly good server is found.
class MehController extends ChangeNotifier {
  MehController({SingBox? singBox}) : _singBox = singBox ?? SingBox.instance;

  final SingBox _singBox;

  MehPhase phase = MehPhase.disconnected;

  /// Persian status line (kept for accessibility/future UI; the
  /// one-button screen itself shows only «وصل شو/قطع کن»).
  String statusText = 'برای اتصال، دکمه رو بزن';

  /// Tested/total while searching, for the progress ring.
  int testedCount = 0;
  int testTotal = 0;

  /// Name (with flag when the list provides one) of the active server.
  String? activeServerName;

  /// Last measured through-tunnel latency of the active server.
  int? activePingMs;

  bool _userDisconnected = false;
  bool _busy = false;

  /// True while the tunnel is up but real traffic is still being
  /// verified. Core "connected" events must not flip the UI to
  /// connected (or trigger failover) until verification passes.
  bool _verifying = false;

  /// Outbound tag (`meh-0`…) → human name, for group events. Profile
  /// names ARE the tags (the plugin tags outbounds by profile name),
  /// which is what makes selectOutbound switching addressable.
  final Map<String, String> _tagDisplayNames = {};
  int _failoverAttempts = 0;

  /// Bumped on disconnect and on every new search so a stale async
  /// search can never connect after the user changed their mind.
  int _generation = 0;

  StreamSubscription<SingBoxConnectionState>? _stateSub;
  StreamSubscription<List<SingBoxOutboundGroup>>? _groupsSub;

  /// Prefetched funnel input (already de-duplicated + diverse-capped).
  List<ServerCandidate>? _prefetched;
  int _prefetchedAtMs = 0;
  Future<List<ServerCandidate>>? _fetchInFlight;

  bool get isBusy =>
      phase == MehPhase.searching || phase == MehPhase.connecting;

  bool get _platformSupported => vpnPlatformSupported;

  bool get _prefetchFresh =>
      _prefetched != null &&
      DateTime.now().millisecondsSinceEpoch - _prefetchedAtMs <
          _prefetchFreshAge.inMilliseconds;

  /// Starts listening to the core and prefetches subscriptions in the
  /// background so the first tap does not wait for downloads.
  /// Safe to call once from the UI; never throws, never blocks.
  void listen() {
    if (!_platformSupported) return;
    _stateSub ??= _singBox.watchConnectionState().listen(_onCoreState);
    _groupsSub ??= _singBox.watchGroups().listen(_onGroups);
    if (_singBox.isConnected) {
      phase = MehPhase.connected;
      statusText = 'وصل شدی';
    }
    unawaited(_prefetch());
  }

  @override
  void dispose() {
    _generation++;
    _stateSub?.cancel();
    _groupsSub?.cancel();
    super.dispose();
  }

  void _onCoreState(SingBoxConnectionState state) {
    // During verification the tunnel being "up" proves nothing; the
    // verification loop owns the phase until real traffic passes.
    if (_verifying) return;
    switch (state.status) {
      case SingBoxConnectionStatus.connected:
        if (phase != MehPhase.connected) {
          phase = MehPhase.connected;
          statusText = 'وصل شدی';
          _failoverAttempts = 0;
          notifyListeners();
          unawaited(_refreshActivePing());
        }
      case SingBoxConnectionStatus.disconnected:
        if (phase == MehPhase.connected && !_userDisconnected) {
          // The tunnel dropped on its own. The urltest group already
          // covers a single dead server, so reaching here means the
          // whole group failed: search again, at most twice.
          if (_failoverAttempts < 2) {
            _failoverAttempts++;
            statusText = 'اتصال قطع شد؛ دارم سرور تازه پیدا می‌کنم…';
            phase = MehPhase.searching;
            notifyListeners();
            unawaited(_failoverSearch());
          } else {
            phase = MehPhase.failed;
            statusText = 'اتصال برقرار نشد. دوباره تلاش کن';
            notifyListeners();
          }
        }
      case SingBoxConnectionStatus.connecting:
      case SingBoxConnectionStatus.disconnecting:
        break;
    }
  }

  void _onGroups(List<SingBoxOutboundGroup> groups) {
    for (final group in groups) {
      if (group.type != 'urltest') continue;
      final selected = group.selected;
      if (selected.isEmpty || selected == 'auto') continue;
      final display = _tagDisplayNames[selected] ?? selected;
      if (activeServerName != display) {
        activeServerName = display;
        notifyListeners();
      }
      for (final item in group.items) {
        if (item.tag == selected && item.urlTestDelay != null) {
          if (activePingMs != item.urlTestDelay) {
            activePingMs = item.urlTestDelay;
            notifyListeners();
          }
        }
      }
    }
  }

  Future<void> _refreshActivePing() async {
    try {
      final result = await _singBox.pingCurrentServer(
        timeout: const Duration(seconds: 6),
      );
      if (result.success && phase == MehPhase.connected) {
        activePingMs = result.ping;
        notifyListeners();
      }
    } on Object {
      // The group stream also reports delays; a failed probe is fine.
    }
  }

  /// The one button.
  Future<void> toggle() async {
    if (_busy) return;
    if (phase == MehPhase.connected) {
      _userDisconnected = true;
      _generation++;
      phase = MehPhase.disconnected;
      statusText = 'برای اتصال، دکمه رو بزن';
      activeServerName = null;
      activePingMs = null;
      notifyListeners();
      try {
        await _singBox.disconnect();
      } on Object {
        // Already down.
      }
      return;
    }
    if (!_platformSupported) {
      phase = MehPhase.failed;
      statusText = 'نسخه‌ی این سیستم‌عامل هنوز آماده نیست';
      notifyListeners();
      return;
    }
    _userDisconnected = false;
    _failoverAttempts = 0;
    _busy = true;
    try {
      await _connect();
    } finally {
      _busy = false;
    }
  }

  Future<void> _connect() async {
    // 1) Instant path: last-good group from the previous session.
    final cached = await _loadCache();
    if (cached.isNotEmpty) {
      phase = MehPhase.connecting;
      statusText = 'در حال اتصال به بهترین سرور قبلی…';
      notifyListeners();
      try {
        // secondRoundAvailable: a cached group that is dead or below
        // the usable minimum falls through to a full search instead
        // of settling for a server Google won't open through.
        final outcome = await _connectToLinks(
          cached,
          secondRoundAvailable: true,
        );
        unawaited(_saveCache(_groupWithSpeeds(cached, outcome)));
        unawaited(_recordSpeedHistory(outcome.samples));
        return;
      } on SingBoxPermissionException {
        _permissionDenied();
        return;
      } on _StaleConnectionException {
        return;
      } on _SlowGroupException catch (e) {
        unawaited(_recordSpeedHistory(e.samples));
        // Too slow / dead cache: full search below.
      } on Object {
        // Stale cache: fall through to a full search.
      }
    }
    await _searchAndConnect();
  }

  Future<void> _failoverSearch() async {
    if (_busy) return;
    _busy = true;
    try {
      await _searchAndConnect();
    } finally {
      _busy = false;
    }
  }

  Future<void> _searchAndConnect() async {
    final generation = ++_generation;
    bool stale() => generation != _generation || _userDisconnected;

    phase = MehPhase.searching;
    statusText = 'در حال دریافت سرورها…';
    testedCount = 0;
    testTotal = 0;
    notifyListeners();

    final candidates = await _candidatesForSearch();
    if (stale()) return;
    if (candidates.isEmpty) {
      phase = MehPhase.failed;
      statusText = 'سروری پیدا نشد؛ اینترنتت رو چک کن و دوباره بزن';
      notifyListeners();
      return;
    }

    final history = await _loadHistory();
    if (stale()) return;

    // Stage 1: cheap TCP screen of up to 600 diverse candidates.
    statusText = 'در حال بررسی سریع سرورها…';
    notifyListeners();
    final screened = await screenCandidates(
      candidates,
      concurrency: stage1Concurrency,
      timeout: stage1Timeout,
    );
    if (stale()) return;

    // Stage 2 order: history first, then screen survivors.
    final ordered = orderForStage2(
      screened: screened,
      history: [
        for (var i = 0; i < history.length; i++) history[i].toCandidate(i),
      ],
    );

    // Build core profiles, backfilling past links the core rejects so
    // the real-test budget is spent on testable servers.
    final profiles = <SingBoxServerConfig>[];
    final byId = <String, ServerCandidate>{};
    for (final candidate in ordered) {
      if (profiles.length >= maxTestedServers) break;
      final id = 'meh-${profiles.length}';
      final outbound = SingBoxShareLink.tryParse(candidate.link, tag: id);
      if (outbound == null) continue;
      byId[id] = candidate;
      profiles.add(
        SingBoxServerConfig.fromOutbound(
          outbound.json,
          id: id,
          name: candidate.name,
          link: candidate.link,
        ),
      );
    }
    if (profiles.isEmpty) {
      phase = MehPhase.failed;
      statusText = 'سرور سالمی پیدا نشد. دوباره تلاش کن';
      notifyListeners();
      return;
    }

    testTotal = profiles.length;
    statusText = 'در حال تست سرورها و پیدا کردن بهترین…';
    notifyListeners();

    final results = <LatencyResult>[];
    try {
      await for (final result in _singBox.pingServers(
        profiles,
        method: SingBoxPingMethod.proxyHead,
        concurrency: stage2Concurrency,
        timeout: stage2Timeout,
      )) {
        if (stale()) return;
        testedCount++;
        final candidate = byId[result.serverId];
        if (candidate != null) {
          results.add(
            LatencyResult(
              candidate: candidate,
              success: result.success,
              pingMs: result.success ? result.ping : null,
            ),
          );
        }
        notifyListeners();
        // Clearly good server found: connect now instead of making
        // the user wait for the remaining tests. (Continuing the
        // tests after connecting is not possible with this plugin:
        // while the tunnel is up it can only proxy-test servers that
        // are members of the running group, so a background switch
        // would require dropping the user's connection to re-test.
        // The urltest group still refines among the connected top 8.)
        final best = rankByLatency(results).firstOrNull;
        if (shouldEarlyConnect(tested: testedCount, bestMs: best?.pingMs)) {
          break;
        }
      }
    } on Object {
      // Partial results are still usable.
    }
    if (stale()) return;

    final ranked = rankByLatency(results);
    // No median-ping re-ranking: final selection is by measured
    // download speed, which is what the user actually feels.

    // Two speed-selection rounds: ranked 1-8, then 9-16 only if the
    // first group is dead or below the usable minimum speed.
    final pool = ranked.isNotEmpty
        ? [
            for (final r in ranked)
              _CachedServer(r.candidate.link, r.candidate.name, r.pingMs),
          ]
        // Nobody answered the HTTP probe (the probe target itself may
        // be filtered): still try connecting — the speed test through
        // the tunnel is the final judge.
        : [
            for (final c in ordered.take(maxGroupServers * 2))
              _CachedServer(c.link, c.name, null),
          ];
    final round1 = pool.take(maxGroupServers).toList();
    final round2 = pool.skip(maxGroupServers).take(maxGroupServers).toList();

    phase = MehPhase.connecting;
    statusText = 'در حال اتصال به سریع‌ترین سرور…';
    notifyListeners();
    try {
      final outcome = await _connectToLinks(
        round1,
        secondRoundAvailable: round2.isNotEmpty,
      );
      await _saveCache(_groupWithSpeeds(round1, outcome));
      await _recordSpeedHistory(outcome.samples);
    } on _SlowGroupException catch (slow1) {
      // Round 1 too slow/dead: speed-test round 2 as a new group and
      // keep the overall fastest across both rounds.
      try {
        final outcome2 = await _connectToLinks(round2);
        final best1 = slow1.best;
        if (best1 != null && best1.speedBps > outcome2.speedBps) {
          // Round 1's best was faster after all: reconnect pinned to
          // it (already speed-proven, no re-test needed).
          final outcome = await _connectToLinks(
            round1,
            pinnedServer: best1.server,
            pinnedSpeedBps: best1.speedBps,
          );
          await _saveCache(_groupWithSpeeds(round1, outcome, slow1.samples));
          await _recordSpeedHistory([...slow1.samples, ...outcome2.samples]);
        } else {
          await _saveCache(_groupWithSpeeds(round2, outcome2));
          await _recordSpeedHistory([...slow1.samples, ...outcome2.samples]);
        }
      } on _VerificationFailedException {
        final best1 = slow1.best;
        if (best1 == null) rethrow;
        // Round 2 all dead but round 1 had a slow-but-working server:
        // slow internet beats no internet.
        final outcome = await _connectToLinks(
          round1,
          pinnedServer: best1.server,
          pinnedSpeedBps: best1.speedBps,
        );
        await _saveCache(_groupWithSpeeds(round1, outcome, slow1.samples));
        await _recordSpeedHistory(slow1.samples);
      }
    } on SingBoxPermissionException {
      _permissionDenied();
    } on _StaleConnectionException {
      return;
    } on _VerificationFailedException {
      phase = MehPhase.failed;
      statusText = 'سرورها وصل شدن ولی اینترنت ازشون رد نشد. دوباره تلاش کن';
      notifyListeners();
    } on Object {
      phase = MehPhase.failed;
      statusText = 'اتصال برقرار نشد. دوباره تلاش کن';
      notifyListeners();
    }
  }

  /// [group] reordered fastest-first with measured speeds attached,
  /// ready to cache for the instant path.
  List<_CachedServer> _groupWithSpeeds(
    List<_CachedServer> group,
    _ConnectOutcome outcome, [
    List<_SpeedSample> extraSamples = const [],
  ]) {
    final speedByLink = {
      for (final sample in [...extraSamples, ...outcome.samples])
        if (sample.speedBps > 0) sample.server.link: sample.speedBps,
    };
    final withSpeeds = [
      for (final server in group)
        _CachedServer(
          server.link,
          server.name,
          server.pingMs,
          speedByLink[server.link] ?? server.speedBps,
        ),
    ];
    final winnerIndex = withSpeeds.indexWhere(
      (server) => server.link == outcome.server.link,
    );
    return verifiedFirst(withSpeeds, winnerIndex);
  }

  /// Records every speed-proven server into history with its measured
  /// download speed, so faster servers are tried first next time.
  Future<void> _recordSpeedHistory(List<_SpeedSample> samples) {
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    return _recordHistory([
      for (final sample in samples)
        if (sample.speedBps > 0)
          HistoryEntry(
            link: sample.server.link,
            name: sample.server.name,
            pingMs: sample.latencyMs ?? sample.server.pingMs,
            updatedAtMs: nowMs,
            downloadSpeedBps: sample.speedBps,
          ),
    ]);
  }

  /// Connects [servers] as one group and speed-selects the winner.
  ///
  /// Routing rules are (re)applied before every connect: plain UDP
  /// DNS through the proxy first (8.8.8.8, then 1.1.1.1 — DoH/DoT
  /// turned out blocked through some public servers, which left
  /// Google unopenable), DoH as third fallback, IPv4 only (broken
  /// IPv6 paths black-hole apps instead of falling back), and QUIC
  /// blocked (UDP/443 black holes make browsers hang; rejecting it
  /// forces instant TCP fallback). proxyAll + bypassLan keep defaults.
  ///
  /// The tunnel coming up is NOT success, and neither is a low ping:
  /// profiles are speed-tested in ranked order with a real download
  /// through the tunnel (`testSpeed`). The first at/above 1.5 Mbps is
  /// accepted immediately (the main connect-time saver); otherwise
  /// the whole group is measured and the fastest wins. If the best
  /// is below 400 kbps (or dead) and [secondRoundAvailable], throws
  /// [_SlowGroupException] with the measurements so the caller can
  /// try the next candidate round and keep the overall fastest.
  /// Only when nothing moved bytes and no round is left does it throw
  /// [_VerificationFailedException] (tunnel disconnected first —
  /// never a fake «connected»). [_StaleConnectionException] when the
  /// user cancelled meanwhile.
  ///
  /// With [pinnedServer] set, connects pinned to that already
  /// speed-proven server without re-testing (used to return to round
  /// 1's best after round 2 measured slower/dead).
  Future<_ConnectOutcome> _connectToLinks(
    List<_CachedServer> servers, {
    bool secondRoundAvailable = false,
    _CachedServer? pinnedServer,
    int pinnedSpeedBps = 0,
  }) async {
    final generation = _generation;
    bool stale() => generation != _generation || _userDisconnected;

    final profiles = <SingBoxServerConfig>[];
    final kept = <_CachedServer>[];
    _tagDisplayNames.clear();
    for (final server in servers) {
      final tag = 'meh-${profiles.length}';
      final outbound = SingBoxShareLink.tryParse(server.link, tag: tag);
      if (outbound == null) continue;
      _tagDisplayNames[tag] = server.name.isEmpty
          ? displayNameOf(server.link, fallback: outbound.type)
          : server.name;
      kept.add(server);
      profiles.add(
        SingBoxServerConfig.fromOutbound(
          outbound.json,
          id: tag,
          // The plugin tags each outbound with the profile NAME, so
          // the name must be the tag for selectOutbound to address it.
          name: tag,
          link: server.link,
        ),
      );
    }
    if (profiles.isEmpty) {
      throw const SingBoxConfigException('No usable server links.');
    }
    final pinnedIndex = pinnedServer == null
        ? -1
        : kept.indexWhere((server) => server.link == pinnedServer.link);

    await _singBox.saveRoutingRules(
      const SingBoxRoutingRules(
        dnsServers: [
          'udp://8.8.8.8',
          'udp://1.1.1.1',
          'https://1.1.1.1/dns-query',
        ],
        ipVersion: SingBoxIpVersion.ipv4,
        blockQuic: true,
      ),
    );
    if (stale()) throw const _StaleConnectionException();

    phase = MehPhase.connecting;
    statusText = 'در حال اتصال و تست سرعت سرورها…';
    notifyListeners();

    _verifying = true;
    try {
      // Pin the selector first so speed attempts are deterministic
      // (meh-0, meh-1, …), instead of whatever the urltest group
      // happens to pick. The winner stays pinned: returning to
      // `auto` could re-select a profile that just measured dead.
      // If the pinned server later dies, the tunnel-drop re-search
      // finds a fresh group.
      await _singBox.connectToServers(
        profiles,
        selectedId: 'meh-${pinnedIndex >= 0 ? pinnedIndex : 0}',
        timeout: const Duration(seconds: 25),
      );
      if (stale()) {
        await _disconnectQuietly();
        throw const _StaleConnectionException();
      }
      if (pinnedIndex >= 0) {
        _markConnected(pinnedIndex, kept, null);
        return _ConnectOutcome(kept[pinnedIndex], pinnedSpeedBps, const []);
      }

      final samples = <_SpeedSample>[];
      var selected = 0;
      for (final attempt in verificationAttemptOrder(profiles.length)) {
        if (stale()) {
          await _disconnectQuietly();
          throw const _StaleConnectionException();
        }
        if (attempt != selected) {
          try {
            await _singBox.selectOutbound(
              SingBoxConfigBuilder.proxyTag,
              'meh-$attempt',
            );
            selected = attempt;
          } on Object {
            samples.add(_SpeedSample(kept[attempt], 0, null));
            continue; // Unswitchable profile counts as dead.
          }
          await Future<void>.delayed(verifySettleDelay);
          if (stale()) {
            await _disconnectQuietly();
            throw const _StaleConnectionException();
          }
        }
        final result = await _singBox.testSpeed(maxRuntime: verifyMaxRuntime);
        if (stale()) {
          await _disconnectQuietly();
          throw const _StaleConnectionException();
        }
        final speedBps = result.success ? result.downloadSpeed : 0;
        samples.add(
          _SpeedSample(kept[attempt], speedBps, result.latency?.inMilliseconds),
        );
        final verdict = speedVerdict(
          measuredBps: [for (final sample in samples) sample.speedBps],
          totalProfiles: profiles.length,
          secondRoundAvailable: secondRoundAvailable,
        );
        if (verdict == SpeedVerdict.acceptNow) {
          _markConnected(attempt, kept, result.latency?.inMilliseconds);
          return _ConnectOutcome(kept[attempt], speedBps, samples);
        }
      }

      // Whole group measured, none fast enough to accept early.
      final verdict = speedVerdict(
        measuredBps: [for (final sample in samples) sample.speedBps],
        totalProfiles: profiles.length,
        secondRoundAvailable: secondRoundAvailable,
      );
      if (verdict == SpeedVerdict.secondRound) {
        await _disconnectQuietly();
        throw _SlowGroupException(samples);
      }
      final bestIndex = fastestSpeedIndex([
        for (final sample in samples) sample.speedBps,
      ]);
      if (verdict == SpeedVerdict.fail || bestIndex == null) {
        await _disconnectQuietly();
        throw const _VerificationFailedException();
      }
      // acceptBest: switch to the fastest measured profile.
      if (bestIndex != selected) {
        await _singBox.selectOutbound(
          SingBoxConfigBuilder.proxyTag,
          'meh-$bestIndex',
        );
        await Future<void>.delayed(verifySettleDelay);
        if (stale()) {
          await _disconnectQuietly();
          throw const _StaleConnectionException();
        }
      }
      _markConnected(bestIndex, kept, samples[bestIndex].latencyMs);
      return _ConnectOutcome(
        kept[bestIndex],
        samples[bestIndex].speedBps,
        samples,
      );
    } finally {
      _verifying = false;
    }
  }

  void _markConnected(int index, List<_CachedServer> kept, int? latencyMs) {
    activeServerName = _tagDisplayNames['meh-$index'];
    activePingMs = latencyMs ?? kept[index].pingMs;
    _failoverAttempts = 0;
    phase = MehPhase.connected;
    statusText = 'وصل شدی';
    notifyListeners();
  }

  Future<void> _disconnectQuietly() async {
    try {
      await _singBox.disconnect();
    } on Object {
      // Already down.
    }
  }

  void _permissionDenied() {
    phase = MehPhase.failed;
    statusText = 'برای اتصال باید اجازه‌ی VPN رو بدی';
    notifyListeners();
  }

  // --- Prefetch -------------------------------------------------------

  /// Background prefetch at app start. Never throws, never blocks UI.
  Future<void> _prefetch() async {
    try {
      if (_prefetchFresh) return;
      final stored = await _loadPrefetch();
      if (stored != null && _prefetchFresh) return;
      await _fetchAndStoreCandidates();
    } on Object {
      // Prefetch is an optimisation; the tap path fetches anyway.
    }
  }

  /// Funnel input for a search: fresh prefetch when available, else a
  /// live fetch, else the stale prefetch as a last resort.
  Future<List<ServerCandidate>> _candidatesForSearch() async {
    if (_prefetchFresh) return _prefetched!;
    await _loadPrefetch();
    if (_prefetchFresh) return _prefetched!;
    final fetched = await _fetchAndStoreCandidates();
    if (fetched.isNotEmpty) return fetched;
    return _prefetched ?? const [];
  }

  /// Fetches every source in parallel (sharing one in-flight fetch
  /// between prefetch and a tap), reduces to the funnel input, and
  /// caches it in memory + SharedPreferences.
  Future<List<ServerCandidate>> _fetchAndStoreCandidates() {
    return _fetchInFlight ??= () async {
      try {
        final perSource = await Future.wait([
          for (final source in subscriptionSources) _fetchSource(source),
        ]);
        final all = [for (final list in perSource) ...list];
        if (all.isEmpty) return const <ServerCandidate>[];
        final funnelInput = selectDiverse(dedupe(all), cap: maxScreenedServers);
        _prefetched = funnelInput;
        _prefetchedAtMs = DateTime.now().millisecondsSinceEpoch;
        unawaited(_savePrefetch(funnelInput));
        return funnelInput;
      } finally {
        _fetchInFlight = null;
      }
    }();
  }

  Future<List<ServerCandidate>> _fetchSource(SubscriptionSource source) async {
    for (final url in source.urls) {
      try {
        final response = await http
            .get(Uri.parse(url), headers: const {'User-Agent': 'MehVPN/2.2'})
            .timeout(const Duration(seconds: 15));
        if (response.statusCode != 200 || response.body.isEmpty) continue;
        final candidates = extractCandidates(
          response.body,
          sourcePriority: source.priority,
        );
        if (candidates.isNotEmpty) return candidates;
      } on Object {
        // Try the mirror.
      }
    }
    return const [];
  }

  Future<List<ServerCandidate>?> _loadPrefetch() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final raw = prefs.getString(_prefetchKey);
      if (raw == null) return null;
      final decoded = jsonDecode(raw);
      if (decoded is! Map) return null;
      final savedAt = (decoded['savedAt'] as num?)?.toInt() ?? 0;
      final entries = decoded['candidates'];
      if (entries is! List || entries.isEmpty) return null;
      final candidates = <ServerCandidate>[];
      for (final entry in entries) {
        if (entry is! Map) continue;
        final link = entry['link'];
        if (link is! String || link.isEmpty) continue;
        final scheme = link.contains('://')
            ? link.substring(0, link.indexOf('://')).toLowerCase()
            : '';
        candidates.add(
          ServerCandidate(
            link: link,
            protocol: scheme,
            name: displayNameOf(link, fallback: scheme),
            sourcePriority: (entry['priority'] as num?)?.toInt() ?? 9,
            order: (entry['order'] as num?)?.toInt() ?? candidates.length,
          ),
        );
      }
      if (candidates.isEmpty) return null;
      // Keep the fresher copy if a fetch already landed.
      if (savedAt >= _prefetchedAtMs) {
        _prefetched = candidates;
        _prefetchedAtMs = savedAt;
      }
      return candidates;
    } on Object {
      return null;
    }
  }

  Future<void> _savePrefetch(List<ServerCandidate> candidates) async {
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString(
        _prefetchKey,
        jsonEncode({
          'savedAt': _prefetchedAtMs,
          'candidates': [
            for (final c in candidates)
              {'link': c.link, 'priority': c.sourcePriority, 'order': c.order},
          ],
        }),
      );
    } on Object {
      // Cache is an optimisation, never a requirement.
    }
  }

  // --- History --------------------------------------------------------

  Future<List<HistoryEntry>> _loadHistory() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final raw = prefs.getString(_historyKey);
      if (raw == null) return const [];
      final decoded = jsonDecode(raw);
      if (decoded is! List) return const [];
      final entries = [
        for (final entry in decoded) ?HistoryEntry.fromJson(entry),
      ];
      // Prune stale entries on read.
      return mergeHistory(
        entries,
        const [],
        nowMs: DateTime.now().millisecondsSinceEpoch,
      );
    } on Object {
      return const [];
    }
  }

  Future<void> _recordHistory(List<HistoryEntry> fresh) async {
    if (fresh.isEmpty) return;
    try {
      final existing = await _loadHistory();
      final merged = mergeHistory(
        existing,
        fresh,
        nowMs: DateTime.now().millisecondsSinceEpoch,
      );
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString(
        _historyKey,
        jsonEncode([for (final e in merged) e.toJson()]),
      );
    } on Object {
      // History is an optimisation, never a requirement.
    }
  }

  // --- Last-good cache --------------------------------------------------

  Future<List<_CachedServer>> _loadCache() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final raw = prefs.getString(_cacheKey);
      if (raw == null) return const [];
      final decoded = jsonDecode(raw);
      if (decoded is! Map) return const [];
      final savedAt = (decoded['savedAt'] as num?)?.toInt() ?? 0;
      final age = DateTime.now().millisecondsSinceEpoch - savedAt;
      if (age > _cacheMaxAge.inMilliseconds) return const [];
      final servers = decoded['servers'];
      if (servers is! List) return const [];
      return [for (final entry in servers) ?_CachedServer.fromJson(entry)];
    } on Object {
      return const [];
    }
  }

  Future<void> _saveCache(List<_CachedServer> servers) async {
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString(
        _cacheKey,
        jsonEncode({
          'savedAt': DateTime.now().millisecondsSinceEpoch,
          'servers': [for (final s in servers) s.toJson()],
        }),
      );
    } on Object {
      // Cache is an optimisation, never a requirement.
    }
  }
}
