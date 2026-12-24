import 'dart:convert';

/// Pure, testable logic for turning subscription bodies into a small,
/// diverse set of server candidates worth latency-testing.
///
/// Nothing in this file touches the network or the VPN core, so every
/// function here is covered by unit tests.

/// One share link found in a subscription, before core validation.
class ServerCandidate {
  const ServerCandidate({
    required this.link,
    required this.protocol,
    required this.name,
    required this.sourcePriority,
    required this.order,
  });

  /// The original share link (`vless://…`, `ss://…`, …).
  final String link;

  /// Lower-case scheme, e.g. `vless`, `hysteria2`, `ss`.
  final String protocol;

  /// Display name from the link fragment, or the protocol when unnamed.
  final String name;

  /// Lower is more trusted (Reza's own collector is 0).
  final int sourcePriority;

  /// Position inside its source, for stable ordering.
  final int order;

  @override
  String toString() => 'ServerCandidate($protocol, $name)';
}

/// Schemes the sing-box core can actually connect to.
const supportedSchemes = <String>{
  'vless',
  'vmess',
  'trojan',
  'ss',
  'hysteria2',
  'hy2',
  'hysteria',
  'tuic',
  'anytls',
  'wireguard',
  'wg',
  'socks',
  'socks5',
};

/// Protocol preference when picking the test set: modern, censorship-
/// resistant transports first, plain/obsolete ones last.
const protocolPreference = <String>[
  'vless',
  'hysteria2',
  'hy2',
  'trojan',
  'tuic',
  'vmess',
  'ss',
  'anytls',
  'wireguard',
  'wg',
  'hysteria',
  'socks5',
  'socks',
];

final _linkPattern = RegExp(
  r'(vless|vmess|trojan|ss|hysteria2|hy2|hysteria|tuic|anytls|wireguard|wg|socks5|socks)://[^\s"<>]+',
  caseSensitive: false,
);

/// Extracts share links from a subscription [body].
///
/// Handles the three shapes seen in the wild: plain one-link-per-line,
/// a whole body base64-encoded (Reza's `all_base64.txt`), and links
/// embedded in other text. Returns candidates in source order.
List<ServerCandidate> extractCandidates(
  String body, {
  required int sourcePriority,
}) {
  var text = body.trim();
  if (!_linkPattern.hasMatch(text)) {
    final decoded = _tryBase64Decode(text);
    if (decoded != null) text = decoded;
  }
  final candidates = <ServerCandidate>[];
  var order = 0;
  for (final match in _linkPattern.allMatches(text)) {
    final link = _trimTrailingPunctuation(match.group(0)!);
    final scheme = link.substring(0, link.indexOf('://')).toLowerCase();
    if (!supportedSchemes.contains(scheme)) continue;
    candidates.add(
      ServerCandidate(
        link: link,
        protocol: scheme,
        name: displayNameOf(link, fallback: scheme),
        sourcePriority: sourcePriority,
        order: order++,
      ),
    );
  }
  return candidates;
}

String _trimTrailingPunctuation(String link) {
  var result = link;
  while (result.isNotEmpty && '),.;]'.contains(result[result.length - 1])) {
    result = result.substring(0, result.length - 1);
  }
  return result;
}

String? _tryBase64Decode(String text) {
  final compact = text.replaceAll(RegExp(r'\s'), '');
  if (compact.length < 32) return null;
  if (!RegExp(r'^[A-Za-z0-9+/=_-]+$').hasMatch(compact)) return null;
  try {
    var normalized = compact.replaceAll('-', '+').replaceAll('_', '/');
    while (normalized.length % 4 != 0) {
      normalized += '=';
    }
    final decoded = utf8.decode(base64.decode(normalized));
    return _linkPattern.hasMatch(decoded) ? decoded : null;
  } on FormatException {
    return null;
  }
}

/// Server endpoint (`host:port`) parsed from a share link, when possible.
///
/// This is the funnel's identity: public lists repost the same physical
/// server under many names, UUIDs and even protocols, and testing each
/// copy wastes the budget that could test a different server.
class Endpoint {
  const Endpoint(this.host, this.port);

  final String host;
  final int port;

  String get key => '$host:$port';

  @override
  String toString() => key;
}

const _defaultPorts = <String, int>{
  'vless': 443,
  'trojan': 443,
  'hysteria2': 443,
  'hy2': 443,
  'hysteria': 443,
  'tuic': 443,
  'anytls': 443,
  'ss': 8388,
  'socks': 1080,
  'socks5': 1080,
  'wireguard': 51820,
  'wg': 51820,
};

/// Parses the endpoint of a share [link]; `null` when unparseable.
///
/// Handles URI-style links (`vless://uuid@host:port?…`), VMess
/// (base64 JSON with `add`/`port`), Shadowsocks in both SIP002
/// (`ss://base64@host:port`) and legacy (`ss://base64(method:pass@host:port)`)
/// shapes, and IPv6 literals.
Endpoint? endpointOf(String link) {
  final schemeEnd = link.indexOf('://');
  if (schemeEnd <= 0) return null;
  final scheme = link.substring(0, schemeEnd).toLowerCase();
  if (scheme == 'vmess') return _vmessEndpoint(link.substring(schemeEnd + 3));
  if (scheme == 'ss') {
    // Legacy shape has no '@': the whole authority is base64, which
    // Uri would otherwise mistake for a hostname.
    final authority = link
        .substring(schemeEnd + 3)
        .split(RegExp(r'[/?#]'))
        .first;
    if (!authority.contains('@')) {
      return _legacySsEndpoint(link.substring(schemeEnd + 3));
    }
  }
  final uri = Uri.tryParse(link);
  if (uri != null && uri.host.isNotEmpty) {
    return _endpoint(uri.host, uri.hasPort ? uri.port : _defaultPorts[scheme]);
  }
  return null;
}

Endpoint? _endpoint(String host, int? port) {
  var normalized = host.trim().toLowerCase();
  if (normalized.endsWith('.')) {
    normalized = normalized.substring(0, normalized.length - 1);
  }
  if (normalized.isEmpty || port == null || port <= 0 || port > 65535) {
    return null;
  }
  return Endpoint(normalized, port);
}

Endpoint? _vmessEndpoint(String payload) {
  var body = payload.split('#').first.split('?').first.trim();
  try {
    body = body.replaceAll('-', '+').replaceAll('_', '/');
    while (body.length % 4 != 0) {
      body += '=';
    }
    final decoded = jsonDecode(utf8.decode(base64.decode(body)));
    if (decoded is! Map) return null;
    final host = decoded['add'];
    final port = decoded['port'];
    if (host is! String) return null;
    return _endpoint(host, port is num ? port.toInt() : int.tryParse('$port'));
  } on Object {
    return null;
  }
}

Endpoint? _legacySsEndpoint(String payload) {
  var body = payload.split('#').first.split('?').first.trim();
  try {
    body = body.replaceAll('-', '+').replaceAll('_', '/');
    while (body.length % 4 != 0) {
      body += '=';
    }
    final decoded = utf8.decode(base64.decode(body));
    final at = decoded.lastIndexOf('@');
    if (at < 0) return null;
    final hostPort = decoded.substring(at + 1);
    final colon = hostPort.lastIndexOf(':');
    if (colon <= 0) return null;
    var host = hostPort.substring(0, colon);
    if (host.startsWith('[') && host.endsWith(']')) {
      host = host.substring(1, host.length - 1);
    }
    return _endpoint(host, int.tryParse(hostPort.substring(colon + 1)));
  } on Object {
    return null;
  }
}

/// Identity of a link for de-duplication: its server endpoint when
/// parseable, otherwise the whole link minus the `#name` fragment.
String dedupeKey(String link) {
  final endpoint = endpointOf(link);
  if (endpoint != null) return 'ep:${endpoint.key}';
  final hash = link.indexOf('#');
  final core = hash >= 0 ? link.substring(0, hash) : link;
  return 'link:${core.trim().toLowerCase()}';
}

/// Removes duplicate servers (same endpoint), keeping the copy from
/// the most trusted source, then the most preferred protocol.
List<ServerCandidate> dedupe(List<ServerCandidate> candidates) {
  final sorted = [...candidates]
    ..sort((a, b) {
      final bySource = a.sourcePriority.compareTo(b.sourcePriority);
      if (bySource != 0) return bySource;
      final byProtocol = _protocolRank(a.protocol)
          .compareTo(_protocolRank(b.protocol));
      return byProtocol != 0 ? byProtocol : a.order.compareTo(b.order);
    });
  final seen = <String>{};
  return [
    for (final candidate in sorted)
      if (seen.add(dedupeKey(candidate.link))) candidate,
  ];
}

/// Picks at most [cap] candidates for the stage-1 screen.
///
/// Source weighting: roughly half the pool comes from the trusted
/// sources (Reza's own collector + PSG, priority <= 1) and half from
/// the huge community list (mhcfp, priority >= 2), so thousands of
/// mhcfp links cannot drown the smaller, better-curated lists. When
/// one side cannot fill its half, the other side fills the rest.
/// Within each side, selection round-robins across protocols so one
/// flooded protocol (thousands of `ss://` links in some lists) cannot
/// crowd out the rest; within a protocol, trusted sources come first.
List<ServerCandidate> selectDiverse(
  List<ServerCandidate> candidates, {
  int cap = 60,
}) {
  if (candidates.length <= cap) {
    return [...candidates]..sort(_byTrustThenProtocol);
  }
  final trusted = [
    for (final c in candidates)
      if (c.sourcePriority <= 1) c,
  ];
  final community = [
    for (final c in candidates)
      if (c.sourcePriority > 1) c,
  ];
  final trustedCap = cap ~/ 2;
  var selectedTrusted = _selectByProtocol(trusted, trustedCap);
  var selectedCommunity = _selectByProtocol(community, cap - trustedCap);
  // Fill whichever half came up short from the other side's leftovers.
  if (selectedTrusted.length < trustedCap) {
    selectedCommunity = _selectByProtocol(
      community,
      cap - selectedTrusted.length,
    );
  } else if (selectedCommunity.length < cap - trustedCap) {
    selectedTrusted = _selectByProtocol(
      trusted,
      cap - selectedCommunity.length,
    );
  }
  return [...selectedTrusted, ...selectedCommunity];
}

/// Protocol round-robin selection of at most [cap] from [candidates].
List<ServerCandidate> _selectByProtocol(
  List<ServerCandidate> candidates,
  int cap,
) {
  if (cap <= 0) return const [];
  if (candidates.length <= cap) {
    return [...candidates]..sort(_byTrustThenProtocol);
  }
  final byProtocol = <String, List<ServerCandidate>>{};
  for (final candidate in candidates) {
    byProtocol.putIfAbsent(candidate.protocol, () => []).add(candidate);
  }
  for (final list in byProtocol.values) {
    list.sort((a, b) {
      final bySource = a.sourcePriority.compareTo(b.sourcePriority);
      return bySource != 0 ? bySource : a.order.compareTo(b.order);
    });
  }
  final protocols = byProtocol.keys.toList()
    ..sort((a, b) => _protocolRank(a).compareTo(_protocolRank(b)));
  final selected = <ServerCandidate>[];
  var round = 0;
  while (selected.length < cap) {
    var progressed = false;
    for (final protocol in protocols) {
      final list = byProtocol[protocol]!;
      if (round < list.length && selected.length < cap) {
        selected.add(list[round]);
        progressed = true;
      }
    }
    if (!progressed) break;
    round++;
  }
  return selected;
}

int _byTrustThenProtocol(ServerCandidate a, ServerCandidate b) {
  final bySource = a.sourcePriority.compareTo(b.sourcePriority);
  if (bySource != 0) return bySource;
  final byProtocol = _protocolRank(a.protocol)
      .compareTo(_protocolRank(b.protocol));
  return byProtocol != 0 ? byProtocol : a.order.compareTo(b.order);
}

int _protocolRank(String protocol) {
  final index = protocolPreference.indexOf(protocol);
  return index >= 0 ? index : protocolPreference.length;
}

/// A latency measurement for one candidate, as reported by the core.
class LatencyResult {
  const LatencyResult({
    required this.candidate,
    required this.success,
    this.pingMs,
  });

  final ServerCandidate candidate;
  final bool success;
  final int? pingMs;
}

/// Successful results, fastest first. Failures are dropped: a server
/// that cannot answer an HTTP request through the tunnel will not
/// carry user traffic either.
List<LatencyResult> rankByLatency(List<LatencyResult> results) {
  final ok = results.where((r) => r.success && r.pingMs != null).toList()
    ..sort((a, b) => a.pingMs!.compareTo(b.pingMs!));
  return ok;
}

/// Human name of a link: the `#fragment`, URL-decoded, trimmed.
/// Falls back to [fallback] for unnamed links.
String displayNameOf(String link, {required String fallback}) {
  final hash = link.indexOf('#');
  if (hash < 0 || hash == link.length - 1) return fallback;
  var name = link.substring(hash + 1);
  try {
    name = Uri.decodeComponent(name);
  } on ArgumentError {
    // Keep the raw fragment.
  } on FormatException {
    // Keep the raw fragment.
  }
  name = name.trim();
  if (name.isEmpty) return fallback;
  return name.length > 48 ? '${name.substring(0, 48)}…' : name;
}

/// Country flag emoji embedded in a server name, when present
/// (many public lists prefix names with 🇩🇪, 🇳🇱, …).
String? flagOf(String name) {
  final runes = name.runes.toList();
  for (var i = 0; i + 1 < runes.length; i++) {
    final a = runes[i];
    final b = runes[i + 1];
    if (a >= 0x1F1E6 && a <= 0x1F1FF && b >= 0x1F1E6 && b <= 0x1F1FF) {
      return String.fromCharCodes([a, b]);
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Funnel: cheap TCP screen (stage 1) -> real proxy test (stage 2).
// ---------------------------------------------------------------------------

/// Protocols that run over UDP: a TCP connect says nothing about them,
/// so stage 1 must never eliminate them.
const udpProtocols = <String>{
  'hysteria2',
  'hy2',
  'hysteria',
  'tuic',
  'wireguard',
  'wg',
};

bool isUdpProtocol(String protocol) => udpProtocols.contains(protocol);

enum ScreenStatus {
  /// TCP connect succeeded; [ScreenResult.latencyMs] is set.
  alive,

  /// TCP connect failed or timed out.
  dead,

  /// Not screened (UDP protocol, unparseable endpoint, or web): the
  /// candidate passes through with neutral priority.
  skipped,
}

class ScreenResult {
  const ScreenResult(this.candidate, this.status, [this.latencyMs]);

  final ServerCandidate candidate;
  final ScreenStatus status;
  final int? latencyMs;
}

/// Orders stage-2 candidates for the real proxy test, best first:
///
/// 1. [history] servers that worked before (they skip the queue),
/// 2. stage-1 survivors by TCP latency, with UDP pass-throughs merged
///    in at the median survivor latency (neutral: neither first nor
///    last just for being UDP),
/// 3. stage-1 failures, only to fill unused slots — a TCP failure can
///    be a false negative (DPI reset), and the real test is the judge.
///
/// Duplicates (by endpoint/link) across history and screened are kept
/// once, history copy first. The full ordered list is returned (not
/// capped) so the caller can backfill slots whose links the core
/// rejects; the caller caps how many it actually tests.
List<ServerCandidate> orderForStage2({
  required List<ScreenResult> screened,
  List<ServerCandidate> history = const [],
}) {
  final alive = screened.where((r) => r.status == ScreenStatus.alive).toList()
    ..sort(
      (a, b) => (a.latencyMs ?? 1 << 30).compareTo(b.latencyMs ?? 1 << 30),
    );
  final skipped =
      screened.where((r) => r.status == ScreenStatus.skipped).toList()
        ..sort((a, b) => _byTrustThenProtocol(a.candidate, b.candidate));
  final dead = screened.where((r) => r.status == ScreenStatus.dead).toList()
    ..sort((a, b) => _byTrustThenProtocol(a.candidate, b.candidate));

  final neutralMs = alive.isEmpty
      ? 500
      : alive[alive.length ~/ 2].latencyMs ?? 500;
  final merged = <ServerCandidate>[];
  var i = 0, j = 0;
  while (i < alive.length || j < skipped.length) {
    final takeAlive =
        j >= skipped.length ||
        (i < alive.length && (alive[i].latencyMs ?? 1 << 30) <= neutralMs);
    merged.add(takeAlive ? alive[i++].candidate : skipped[j++].candidate);
  }

  final seen = <String>{};
  return [
    for (final candidate in [
      ...history,
      ...merged,
      for (final r in dead) r.candidate,
    ])
      if (seen.add(dedupeKey(candidate.link))) candidate,
  ];
}

/// Early-connect rule: after at least [minTested] real tests, a best
/// latency at or below [goodEnoughMs] is not worth making the user
/// wait for the remaining tests.
bool shouldEarlyConnect({
  required int tested,
  required int? bestMs,
  int minTested = 30,
  int goodEnoughMs = 250,
}) => tested >= minTested && bestMs != null && bestMs <= goodEnoughMs;

/// Median of [samples] (successful pings), or null when empty.
int? medianMs(List<int> samples) {
  if (samples.isEmpty) return null;
  final sorted = [...samples]..sort();
  final mid = sorted.length ~/ 2;
  return sorted.length.isOdd
      ? sorted[mid]
      : ((sorted[mid - 1] + sorted[mid]) / 2).round();
}

/// Re-ranks the top of [ranked] by median latency across repeated
/// ping rounds (stability), keeping the rest in latency order.
///
/// [samplesByLink] holds every successful ping per candidate link,
/// including the first round. Candidates with no samples keep their
/// relative order after sampled ones. Used because the plugin's speed
/// test only measures through an already-connected tunnel, so a real
/// per-server download test before connecting is not available.
List<LatencyResult> rankTopByMedian(
  List<LatencyResult> ranked, {
  required Map<String, List<int>> samplesByLink,
  int top = 5,
}) {
  if (ranked.length < 2) return ranked;
  final head = ranked.take(top).toList();
  final tail = ranked.skip(top).toList();
  int medianOf(LatencyResult r) =>
      medianMs(samplesByLink[r.candidate.link] ?? const []) ?? 1 << 30;
  head.sort((a, b) {
    final byMedian = medianOf(a).compareTo(medianOf(b));
    if (byMedian != 0) return byMedian;
    return (a.pingMs ?? 1 << 30).compareTo(b.pingMs ?? 1 << 30);
  });
  return [...head, ...tail];
}

/// One previously-working server, remembered across sessions.
class HistoryEntry {
  const HistoryEntry({
    required this.link,
    required this.name,
    required this.pingMs,
    required this.updatedAtMs,
    this.downloadSpeedBps,
  });

  final String link;
  final String name;
  final int? pingMs;
  final int updatedAtMs;

  /// Measured download speed through the tunnel (bytes/sec) from the
  /// post-connect speed test; null for entries stored before v2.2 or
  /// never speed-tested. Faster history servers are tried first.
  final int? downloadSpeedBps;

  Map<String, dynamic> toJson() => {
    'link': link,
    'name': name,
    'pingMs': pingMs,
    'updatedAtMs': updatedAtMs,
    'downloadSpeedBps': downloadSpeedBps,
  };

  static HistoryEntry? fromJson(Object? json) {
    if (json is! Map) return null;
    final link = json['link'];
    if (link is! String || link.isEmpty) return null;
    return HistoryEntry(
      link: link,
      name: json['name'] as String? ?? '',
      pingMs: (json['pingMs'] as num?)?.toInt(),
      updatedAtMs: (json['updatedAtMs'] as num?)?.toInt() ?? 0,
      // Absent in pre-v2.2 stored history: stays null.
      downloadSpeedBps: (json['downloadSpeedBps'] as num?)?.toInt(),
    );
  }

  ServerCandidate toCandidate(int order) {
    final scheme = link.contains('://')
        ? link.substring(0, link.indexOf('://')).toLowerCase()
        : '';
    return ServerCandidate(
      link: link,
      protocol: scheme,
      name: name.isEmpty ? displayNameOf(link, fallback: scheme) : name,
      // History outranks every subscription source.
      sourcePriority: -1,
      order: order,
    );
  }
}

const maxHistoryEntries = 20;
const historyMaxAge = Duration(days: 7);

/// Merges [fresh] results into [existing] history: newest copy of a
/// server wins, stale entries (older than [historyMaxAge]) drop out,
/// order is fastest measured download first (unknown speed last),
/// then most-recently-proven, capped at [maxHistoryEntries].
List<HistoryEntry> mergeHistory(
  List<HistoryEntry> existing,
  List<HistoryEntry> fresh, {
  required int nowMs,
}) {
  final byKey = <String, HistoryEntry>{};
  for (final entry in [...existing, ...fresh]) {
    final key = dedupeKey(entry.link);
    final current = byKey[key];
    if (current == null || entry.updatedAtMs >= current.updatedAtMs) {
      byKey[key] = entry;
    }
  }
  final merged =
      byKey.values
          .where((e) => nowMs - e.updatedAtMs <= historyMaxAge.inMilliseconds)
          .toList()
        ..sort((a, b) {
          final bySpeed = (b.downloadSpeedBps ?? 0).compareTo(
            a.downloadSpeedBps ?? 0,
          );
          if (bySpeed != 0) return bySpeed;
          final byTime = b.updatedAtMs.compareTo(a.updatedAtMs);
          if (byTime != 0) return byTime;
          return (a.pingMs ?? 1 << 30).compareTo(b.pingMs ?? 1 << 30);
        });
  return merged.take(maxHistoryEntries).toList();
}

/// Post-connect traffic verification decision: the tunnel only counts
/// as working when a real download through it moved bytes. A tunnel
/// that "connects" but passes no traffic (dead DNS, broken IPv6,
/// QUIC black hole, fake server) must never be shown as connected.
bool isTrafficVerified({
  required bool success,
  required int downloadSpeedBytesPerSecond,
}) => success && downloadSpeedBytesPerSecond > 0;

/// Order in which connected profiles are traffic-verified: the
/// fastest-ranked profile first, then each next one until one passes.
List<int> verificationAttemptOrder(int profileCount) => [
  for (var i = 0; i < profileCount; i++) i,
];

/// [items] reordered so the verified entry leads (it becomes the
/// first tried next session), the rest keep their relative order.
List<T> verifiedFirst<T>(List<T> items, int verifiedIndex) {
  if (verifiedIndex <= 0 || verifiedIndex >= items.length) {
    return List.of(items);
  }
  return [
    items[verifiedIndex],
    for (var i = 0; i < items.length; i++)
      if (i != verifiedIndex) items[i],
  ];
}

// ---------------------------------------------------------------------------
// Speed-based final selection.
//
// Ping alone picks overloaded servers: a 100ms ping says nothing about
// throughput. The final pick is therefore made by real download speed
// through the tunnel (bytes/sec, as the core reports it).
// ---------------------------------------------------------------------------

/// Accept a server immediately at or above this download speed
/// (1.5 Mbps): good enough that testing the rest is wasted time.
const speedAcceptBps = 187500;

/// Below this download speed (400 kbps) a group counts as too slow:
/// if another candidate round exists, it gets tried before settling.
const speedMinimumBps = 50000;

enum SpeedVerdict {
  /// A measured server is fast enough: stop testing, use it.
  acceptNow,

  /// Not all profiles measured yet and none fast enough so far.
  keepTesting,

  /// Whole group measured, best is below the minimum (or dead), and
  /// another candidate round is available: try it.
  secondRound,

  /// Whole group measured; settle for the fastest one that moved
  /// bytes, even if below the minimum (no better round exists).
  acceptBest,

  /// Nothing moved any bytes and no round is left: fail honestly.
  fail,
}

/// Index of the fastest positive speed in [speedsBps] (attempt order),
/// or null when every measurement is zero/failed.
int? fastestSpeedIndex(List<int> speedsBps) {
  int? best;
  for (var i = 0; i < speedsBps.length; i++) {
    if (speedsBps[i] > 0 && (best == null || speedsBps[i] > speedsBps[best])) {
      best = i;
    }
  }
  return best;
}

/// Decides what to do given the speeds measured so far (bytes/sec, in
/// attempt order; 0 = failed/dead) out of [totalProfiles] in the group.
SpeedVerdict speedVerdict({
  required List<int> measuredBps,
  required int totalProfiles,
  required bool secondRoundAvailable,
}) {
  if (measuredBps.any((bps) => bps >= speedAcceptBps)) {
    return SpeedVerdict.acceptNow;
  }
  if (measuredBps.length < totalProfiles) return SpeedVerdict.keepTesting;
  final bestIndex = fastestSpeedIndex(measuredBps);
  if (bestIndex == null) {
    return secondRoundAvailable ? SpeedVerdict.secondRound : SpeedVerdict.fail;
  }
  if (measuredBps[bestIndex] >= speedMinimumBps) {
    return SpeedVerdict.acceptBest;
  }
  return secondRoundAvailable
      ? SpeedVerdict.secondRound
      : SpeedVerdict.acceptBest;
}
