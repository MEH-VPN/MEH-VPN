import 'dart:async';
import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:sing_box/sing_box.dart';

import 'config_pipeline.dart';
import 'platform_support.dart';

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

/// How many servers get a real through-tunnel latency test per search.
const maxTestedServers = 60;

/// How many of the fastest servers are handed to the core. They form a
/// sing-box `urltest` group, so if the active server dies the core
/// switches to the next-fastest by itself — that is the failover.
const maxGroupServers = 8;

const _cacheKey = 'meh_last_good_servers_v1';
const _cacheMaxAge = Duration(hours: 48);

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
/// Flow on tap: try the cached last-good group first (instant), and
/// only if that fails fetch every subscription, de-duplicate, pick a
/// diverse sample, latency-test it through the tunnel protocol itself
/// (HTTP via the proxy, not ICMP), then connect to the fastest group.
class MehController extends ChangeNotifier {
  MehController({SingBox? singBox}) : _singBox = singBox ?? SingBox.instance;

  final SingBox _singBox;

  MehPhase phase = MehPhase.disconnected;

  /// Persian status line under the button.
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
  int _failoverAttempts = 0;
  StreamSubscription<SingBoxConnectionState>? _stateSub;
  StreamSubscription<List<SingBoxOutboundGroup>>? _groupsSub;

  bool get isBusy =>
      phase == MehPhase.searching || phase == MehPhase.connecting;

  bool get _platformSupported => vpnPlatformSupported;

  /// Starts listening to the core. Safe to call once from the UI.
  void listen() {
    if (!_platformSupported) return;
    _stateSub ??= _singBox.watchConnectionState().listen(_onCoreState);
    _groupsSub ??= _singBox.watchGroups().listen(_onGroups);
    if (_singBox.isConnected) {
      phase = MehPhase.connected;
      statusText = 'وصل شدی';
    }
  }

  @override
  void dispose() {
    _stateSub?.cancel();
    _groupsSub?.cancel();
    super.dispose();
  }

  void _onCoreState(SingBoxConnectionState state) {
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
      if (activeServerName != selected) {
        activeServerName = selected;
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
        await _connectToLinks(cached);
        return;
      } on SingBoxPermissionException {
        _permissionDenied();
        return;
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
    phase = MehPhase.searching;
    statusText = 'در حال دریافت سرورها…';
    testedCount = 0;
    testTotal = 0;
    notifyListeners();

    final candidates = await _fetchAllCandidates();
    if (candidates.isEmpty) {
      phase = MehPhase.failed;
      statusText = 'سروری پیدا نشد؛ اینترنتت رو چک کن و دوباره بزن';
      notifyListeners();
      return;
    }

    final sample = selectDiverse(dedupe(candidates), cap: maxTestedServers);
    final profiles = <SingBoxServerConfig>[];
    final byId = <String, ServerCandidate>{};
    for (var i = 0; i < sample.length; i++) {
      final candidate = sample[i];
      final outbound = SingBoxShareLink.tryParse(candidate.link, tag: 'meh-$i');
      if (outbound == null) continue;
      final id = 'meh-$i';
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
        concurrency: 16,
        timeout: const Duration(seconds: 4),
      )) {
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
        // Good enough, fast enough: do not make the user wait for the
        // long tail of slow servers.
        final best = rankByLatency(results).firstOrNull;
        if (testedCount >= 30 && best != null && best.pingMs! <= 200) {
          break;
        }
      }
    } on Object {
      // Partial results are still usable.
    }

    final ranked = rankByLatency(results);
    final chosen = ranked.isNotEmpty
        ? [
            for (final r in ranked.take(maxGroupServers))
              _CachedServer(r.candidate.link, r.candidate.name, r.pingMs),
          ]
        // Nobody answered the HTTP probe (the probe target itself may
        // be filtered): still try connecting — the core's urltest
        // group makes the final call.
        : [
            for (final c in sample.take(maxGroupServers))
              _CachedServer(c.link, c.name, null),
          ];

    phase = MehPhase.connecting;
    statusText = 'در حال اتصال به بهترین سرور…';
    notifyListeners();
    try {
      await _connectToLinks(chosen);
      await _saveCache(chosen);
    } on SingBoxPermissionException {
      _permissionDenied();
    } on Object {
      phase = MehPhase.failed;
      statusText = 'اتصال برقرار نشد. دوباره تلاش کن';
      notifyListeners();
    }
  }

  Future<void> _connectToLinks(List<_CachedServer> servers) async {
    final profiles = <SingBoxServerConfig>[];
    for (var i = 0; i < servers.length; i++) {
      final outbound = SingBoxShareLink.tryParse(
        servers[i].link,
        tag: 'meh-$i',
      );
      if (outbound == null) continue;
      profiles.add(
        SingBoxServerConfig.fromOutbound(
          outbound.json,
          id: 'meh-$i',
          name: servers[i].name.isEmpty
              ? displayNameOf(servers[i].link, fallback: outbound.type)
              : servers[i].name,
          link: servers[i].link,
        ),
      );
    }
    if (profiles.isEmpty) {
      throw const SingBoxConfigException('No usable server links.');
    }
    activeServerName = profiles.first.name;
    activePingMs = servers.first.pingMs;
    // No selectedId: the selector defaults to the urltest group, which
    // keeps the fastest living server active and fails over by itself.
    await _singBox.connectToServers(
      profiles,
      timeout: const Duration(seconds: 25),
    );
    phase = MehPhase.connected;
    statusText = 'وصل شدی';
    notifyListeners();
    unawaited(_refreshActivePing());
  }

  void _permissionDenied() {
    phase = MehPhase.failed;
    statusText = 'برای اتصال باید اجازه‌ی VPN رو بدی';
    notifyListeners();
  }

  Future<List<ServerCandidate>> _fetchAllCandidates() async {
    final perSource = await Future.wait([
      for (final source in subscriptionSources) _fetchSource(source),
    ]);
    return [for (final list in perSource) ...list];
  }

  Future<List<ServerCandidate>> _fetchSource(SubscriptionSource source) async {
    for (final url in source.urls) {
      try {
        final response = await http
            .get(Uri.parse(url), headers: const {'User-Agent': 'MehVPN/2.0'})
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
