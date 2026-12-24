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

/// Identity of a link for de-duplication: everything except the
/// `#name` fragment, so the same server reposted under another name
/// is only tested once.
String dedupeKey(String link) {
  final hash = link.indexOf('#');
  final core = hash >= 0 ? link.substring(0, hash) : link;
  return core.trim().toLowerCase();
}

/// Removes duplicate servers, keeping the copy from the most trusted
/// source (then the earliest occurrence).
List<ServerCandidate> dedupe(List<ServerCandidate> candidates) {
  final sorted = [...candidates]
    ..sort((a, b) {
      final bySource = a.sourcePriority.compareTo(b.sourcePriority);
      return bySource != 0 ? bySource : a.order.compareTo(b.order);
    });
  final seen = <String>{};
  return [
    for (final candidate in sorted)
      if (seen.add(dedupeKey(candidate.link))) candidate,
  ];
}

/// Picks at most [cap] candidates to latency-test, round-robin across
/// protocols so one flooded protocol (thousands of `ss://` links in
/// some lists) cannot crowd out the rest. Within a protocol, trusted
/// sources come first.
List<ServerCandidate> selectDiverse(
  List<ServerCandidate> candidates, {
  int cap = 60,
}) {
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
