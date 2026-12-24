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
/// screen (128 concurrent, 1.5s timeout; UDP protocols pass through).
const maxScreenedServers = 1000;
const stage1Concurrency = 128;
const stage1Timeout = Duration(milliseconds: 1500);

/// Funnel stage 2: at most this many survivors (history first) get a
/// real through-proxy latency test (32 concurrent, 2.5s timeout).
const maxTestedServers = 100;
const stage2Concurrency = 32;
const stage2Timeout = Duration(milliseconds: 2500);

/// How many of the fastest servers are handed to the core. They form a
/// sing-box `urltest` group, so if the active server dies the core
/// switches to the next-fastest by itself — that is the failover.
const maxGroupServers = 8;

/// Post-connect verification: a real download through the tunnel,
/// bounded per profile. Only a passing download may show «قطع کن».
const verifyMaxRuntime = Duration(seconds: 8);
const verifySettleDelay = Duration(milliseconds: 600);

/// Every connected profile failed real-traffic verification.
class _VerificationFailedException implements Exception {
  const _VerificationFailedException();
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
  const _CachedServer(this.link, this.name, this.pingMs);

  final String link;
  final String name;
  final int? pingMs;

  Map<String, dynamic> toJson() => {
    'link': link,
    'name': name,
    'pingMs': pingMs,
  };

  static _CachedServer? fromJson(Object? json) {
    if (json is! Map) return null;
    final link = json['link'];
    if (link is! String || link.isEmpty) return null;
    return _CachedServer(
      link,
      json['name'] as String? ?? '',
      (json['pingMs'] as num?)?.toInt(),
    );
  }
}

/// Drives the whole app: one tap in, best server out.
///
/// Funnel flow: subscriptions are prefetched in the background at app
/// start; on tap the cached last-good group is tried first (instant),
/// and only if that fails does the funnel run — de-duplicate by server
/// endpoint, diverse sample of up to 1000, cheap TCP screen, then a
/// real through-proxy test of the top 100 (previously-working servers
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
        final verifiedIndex = await _connectToLinks(cached);
        unawaited(
          _recordHistory([
            for (final s in verifiedFirst(cached, verifiedIndex))
              HistoryEntry(
                link: s.link,
                name: s.name,
                pingMs: s.pingMs,
                updatedAtMs: DateTime.now().millisecondsSinceEpoch,
              ),
          ]),
        );
        return;
      } on SingBoxPermissionException {
        _permissionDenied();
        return;
      } on _StaleConnectionException {
        return;
      } on Object {
        // Stale cache (including a group that connects but passes no
        // traffic): fall through to a full search.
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

    // Stage 1: cheap TCP screen of up to 1000 diverse candidates.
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
    var earlyConnect = false;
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
          earlyConnect = true;
          break;
        }
      }
    } on Object {
      // Partial results are still usable.
    }
    if (stale()) return;

    var ranked = rankByLatency(results);
    if (!earlyConnect && ranked.length >= 2) {
      ranked = await _qualityRankTop5(ranked, profiles, byId);
      if (stale()) return;
    }

    final chosen = ranked.isNotEmpty
        ? [
            for (final r in ranked.take(maxGroupServers))
              _CachedServer(r.candidate.link, r.candidate.name, r.pingMs),
          ]
        // Nobody answered the HTTP probe (the probe target itself may
        // be filtered): still try connecting — the core's urltest
        // group makes the final call.
        : [
            for (final c in ordered.take(maxGroupServers))
              _CachedServer(c.link, c.name, null),
          ];

    phase = MehPhase.connecting;
    statusText = 'در حال اتصال به بهترین سرور…';
    notifyListeners();
    try {
      final verifiedIndex = await _connectToLinks(chosen);
      final ordered = verifiedFirst(chosen, verifiedIndex);
      await _saveCache(ordered);
      final nowMs = DateTime.now().millisecondsSinceEpoch;
      final historyLinks = <String>{};
      await _recordHistory([
        // The traffic-proven server first, then the latency-ranked
        // rest, de-duplicated by link.
        for (final s in ordered)
          if (historyLinks.add(s.link))
            HistoryEntry(
              link: s.link,
              name: s.name,
              pingMs: s.pingMs,
              updatedAtMs: nowMs,
            ),
        for (final r in ranked)
          if (historyLinks.add(r.candidate.link))
            HistoryEntry(
              link: r.candidate.link,
              name: r.candidate.name,
              pingMs: r.pingMs,
              updatedAtMs: nowMs,
            ),
      ]);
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

  /// Two extra ping rounds on the top 5, ranked by median latency.
  ///
  /// The plugin's real speed test (`testSpeed`) only measures through
  /// an already-connected tunnel (or the direct connection), so a
  /// per-server download test before connecting is not available;
  /// median-of-3 latency is the honest stability check instead.
  Future<List<LatencyResult>> _qualityRankTop5(
    List<LatencyResult> ranked,
    List<SingBoxServerConfig> profiles,
    Map<String, ServerCandidate> byId,
  ) async {
    final top = ranked.take(5).toList();
    final topLinks = {for (final r in top) r.candidate.link};
    final topProfiles = [
      for (final profile in profiles)
        if (profile.link != null && topLinks.contains(profile.link)) profile,
    ];
    if (topProfiles.length < 2) return ranked;

    final samples = <String, List<int>>{
      for (final r in top)
        if (r.pingMs != null) r.candidate.link: [r.pingMs!],
    };
    for (var round = 0; round < 2; round++) {
      try {
        await for (final result in _singBox.pingServers(
          topProfiles,
          method: SingBoxPingMethod.proxyHead,
          concurrency: topProfiles.length,
          timeout: const Duration(seconds: 2),
        )) {
          final candidate = byId[result.serverId];
          if (candidate != null && result.success) {
            samples.putIfAbsent(candidate.link, () => []).add(result.ping);
          }
        }
      } on Object {
        // Keep whatever samples we have; ranking still works.
      }
    }
    return rankTopByMedian(ranked, samplesByLink: samples);
  }

  /// Connects [servers] as one group and proves real traffic flows.
  ///
  /// Routing rules are (re)applied before every connect: proxied
  /// DoH/DoT DNS (first resolver answers, second is the fallback),
  /// IPv4 only (broken IPv6 paths black-hole apps instead of falling
  /// back), and QUIC blocked (UDP/443 black holes make browsers hang;
  /// rejecting it forces instant TCP fallback). proxyAll + bypassLan
  /// keep their defaults.
  ///
  /// The tunnel coming up is NOT success: each profile, fastest
  /// first, must pass a real download through the tunnel
  /// (`testSpeed`). Failing profiles are switched away from instantly
  /// (`selectOutbound`, no reconnect). Returns the index into
  /// [servers] of the verified profile. Throws
  /// [_VerificationFailedException] when no profile passes (tunnel
  /// disconnected first — never a fake «connected»), and
  /// [_StaleConnectionException] when the user cancelled meanwhile.
  Future<int> _connectToLinks(List<_CachedServer> servers) async {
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

    await _singBox.saveRoutingRules(
      const SingBoxRoutingRules(
        dnsServers: ['https://1.1.1.1/dns-query', 'tls://8.8.8.8'],
        ipVersion: SingBoxIpVersion.ipv4,
        blockQuic: true,
      ),
    );
    if (stale()) throw const _StaleConnectionException();

    phase = MehPhase.connecting;
    statusText = 'در حال اتصال و تست واقعی اینترنت…';
    notifyListeners();

    _verifying = true;
    try {
      // Pin the selector to the fastest profile first so verification
      // attempts are deterministic (meh-0, meh-1, …), instead of
      // whatever the urltest group happens to pick. The verified
      // profile stays pinned: returning to `auto` could re-select a
      // profile that just failed real traffic. If the pinned server
      // later dies, the tunnel-drop re-search finds a fresh group.
      await _singBox.connectToServers(
        profiles,
        selectedId: 'meh-0',
        timeout: const Duration(seconds: 25),
      );
      for (final attempt in verificationAttemptOrder(profiles.length)) {
        if (stale()) {
          await _disconnectQuietly();
          throw const _StaleConnectionException();
        }
        if (attempt > 0) {
          try {
            await _singBox.selectOutbound(
              SingBoxConfigBuilder.proxyTag,
              'meh-$attempt',
            );
          } on Object {
            continue; // Unswitchable profile: try the next one.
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
        if (isTrafficVerified(
          success: result.success,
          downloadSpeedBytesPerSecond: result.downloadSpeed,
        )) {
          activeServerName = _tagDisplayNames['meh-$attempt'];
          activePingMs = result.latency?.inMilliseconds ?? kept[attempt].pingMs;
          _failoverAttempts = 0;
          phase = MehPhase.connected;
          statusText = 'وصل شدی';
          notifyListeners();
          return servers.indexOf(kept[attempt]);
        }
      }
      await _disconnectQuietly();
      throw const _VerificationFailedException();
    } finally {
      _verifying = false;
    }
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
            .get(Uri.parse(url), headers: const {'User-Agent': 'MehVPN/2.1'})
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
