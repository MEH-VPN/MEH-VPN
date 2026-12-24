import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:meh_vpn/config_pipeline.dart';

ServerCandidate candidate(String link, {int source = 0, int order = 0}) {
  return ServerCandidate(
    link: link,
    protocol: link.split('://').first,
    name: displayNameOf(link, fallback: 'x'),
    sourcePriority: source,
    order: order,
  );
}

void main() {
  group('extractCandidates', () {
    test('parses plain one-link-per-line subscriptions', () {
      final body = [
        'vless://uuid@a.example.com:443?security=reality#Germany',
        'ss://YWVzLTEyOC1nY206cGFzcw@b.example.com:8388#Netherlands',
        'not a link',
        'trojan://pass@c.example.com:443#France',
      ].join('\n');
      final result = extractCandidates(body, sourcePriority: 0);
      expect(result, hasLength(3));
      expect(result.map((c) => c.protocol), ['vless', 'ss', 'trojan']);
      expect(result.first.name, 'Germany');
    });

    test('decodes a whole-body base64 subscription', () {
      final plain =
          'vless://uuid@a.example.com:443#One\n'
          'hysteria2://pass@b.example.com:443#Two';
      final body = base64.encode(utf8.encode(plain));
      final result = extractCandidates(body, sourcePriority: 1);
      expect(result, hasLength(2));
      expect(result.last.protocol, 'hysteria2');
      expect(result.first.sourcePriority, 1);
    });

    test('returns empty for an HTML landing page', () {
      final result = extractCandidates(
        '<!DOCTYPE html><html><body>hello</body></html>',
        sourcePriority: 2,
      );
      expect(result, isEmpty);
    });

    test('ignores unsupported schemes', () {
      final result = extractCandidates(
        'ssr://something\nvless://uuid@a.example.com:443#A',
        sourcePriority: 0,
      );
      expect(result, hasLength(1));
      expect(result.single.protocol, 'vless');
    });
  });

  group('dedupe', () {
    test('same server under different names is kept once, trusted first', () {
      final result = dedupe([
        candidate('vless://uuid@a.example.com:443#Copy', source: 2),
        candidate('vless://uuid@a.example.com:443#Original', source: 0),
        candidate('vless://uuid@b.example.com:443#Other', source: 2),
      ]);
      expect(result, hasLength(2));
      expect(result.first.name, 'Original');
    });
  });

  group('selectDiverse', () {
    test('caps the test set and keeps protocol diversity', () {
      final many = <ServerCandidate>[
        for (var i = 0; i < 500; i++)
          candidate('ss://x@ss$i.example.com:8388#ss$i', order: i),
        for (var i = 0; i < 5; i++)
          candidate('vless://u@v$i.example.com:443#v$i', order: i),
        for (var i = 0; i < 5; i++)
          candidate('hysteria2://p@h$i.example.com:443#h$i', order: i),
      ];
      final selected = selectDiverse(many, cap: 60);
      expect(selected, hasLength(60));
      expect(
        selected.where((c) => c.protocol == 'vless'),
        hasLength(5),
        reason: 'rare protocols must not be crowded out by ss flood',
      );
      expect(selected.where((c) => c.protocol == 'hysteria2'), hasLength(5));
    });

    test('roughly half the pool is trusted sources, half community', () {
      final many = <ServerCandidate>[
        for (var i = 0; i < 400; i++)
          candidate(
            'vless://u@trusted$i.example.com:443#t$i',
            source: i.isEven ? 0 : 1,
            order: i,
          ),
        for (var i = 0; i < 400; i++)
          candidate(
            'vless://u@mhcfp$i.example.com:443#m$i',
            source: 2,
            order: i,
          ),
      ];
      final selected = selectDiverse(many, cap: 100);
      expect(selected, hasLength(100));
      expect(selected.where((c) => c.sourcePriority <= 1), hasLength(50));
      expect(selected.where((c) => c.sourcePriority > 1), hasLength(50));
    });

    test('community fills the pool when trusted sources are few', () {
      final many = <ServerCandidate>[
        for (var i = 0; i < 10; i++)
          candidate('vless://u@t$i.example.com:443#t$i', source: 0, order: i),
        for (var i = 0; i < 400; i++)
          candidate('vless://u@m$i.example.com:443#m$i', source: 2, order: i),
      ];
      final selected = selectDiverse(many, cap: 100);
      expect(selected, hasLength(100));
      expect(selected.where((c) => c.sourcePriority <= 1), hasLength(10));
      expect(selected.where((c) => c.sourcePriority > 1), hasLength(90));
    });

    test('returns everything when under the cap, trusted source first', () {
      final selected = selectDiverse([
        candidate('ss://x@a.example.com:8388#A', source: 2),
        candidate('vless://u@b.example.com:443#B', source: 0),
      ], cap: 60);
      expect(selected.first.protocol, 'vless');
    });
  });

  group('rankByLatency', () {
    test('fastest success first, failures dropped', () {
      final a = candidate('vless://u@a.example.com:443#A');
      final b = candidate('vless://u@b.example.com:443#B');
      final c = candidate('vless://u@c.example.com:443#C');
      final ranked = rankByLatency([
        LatencyResult(candidate: a, success: true, pingMs: 420),
        LatencyResult(candidate: b, success: false),
        LatencyResult(candidate: c, success: true, pingMs: 180),
      ]);
      expect(ranked.map((r) => r.candidate.name), ['C', 'A']);
    });
  });

  group('names and flags', () {
    test('decodes URL-escaped fragment names', () {
      expect(
        displayNameOf(
          'vless://u@a.example.com:443#%F0%9F%87%A9%F0%9F%87%AA%20Berlin',
          fallback: 'vless',
        ),
        '🇩🇪 Berlin',
      );
    });

    test('falls back for unnamed links', () {
      expect(
        displayNameOf('vless://u@a.example.com:443', fallback: 'vless'),
        'vless',
      );
    });

    test('extracts flag emoji from a name', () {
      expect(flagOf('🇳🇱 Amsterdam 3'), '🇳🇱');
      expect(flagOf('Amsterdam 3'), isNull);
    });
  });
  funnelTests();
}

void funnelTests() {
  group('endpointOf', () {
    test('parses URI-style links incl. default port and IPv6', () {
      expect(
        endpointOf('vless://uuid@A.Example.com:443?x=1#n')?.key,
        'a.example.com:443',
      );
      expect(
        endpointOf('trojan://pass@b.example.com#n')?.key,
        'b.example.com:443',
      );
      expect(
        endpointOf('vless://uuid@[2001:db8::1]:8443#n')?.key,
        '2001:db8::1:8443',
      );
      expect(endpointOf('hysteria2://pass@c.example.com:36712#n')?.port, 36712);
    });

    test('parses VMess base64 JSON', () {
      final payload = base64.encode(
        utf8.encode(
          jsonEncode({
            'v': '2',
            'ps': 'x',
            'add': 'vm.example.com',
            'port': '8443',
            'id': 'uuid',
          }),
        ),
      );
      expect(endpointOf('vmess://$payload')?.key, 'vm.example.com:8443');
    });

    test('parses Shadowsocks SIP002 and legacy shapes', () {
      final userinfo = base64.encode(utf8.encode('aes-256-gcm:pass'));
      expect(
        endpointOf('ss://$userinfo@ss.example.com:8388#n')?.key,
        'ss.example.com:8388',
      );
      final legacy = base64.encode(
        utf8.encode('aes-256-gcm:pass@old.example.com:9999'),
      );
      expect(endpointOf('ss://$legacy#n')?.key, 'old.example.com:9999');
    });

    test('returns null for unparseable links', () {
      expect(endpointOf('not a link'), isNull);
      expect(endpointOf('vless://'), isNull);
      expect(endpointOf('vmess://!!!'), isNull);
    });
  });

  group('endpoint dedupe', () {
    test('same host:port under other uuid/protocol/name kept once', () {
      final result = dedupe([
        candidate('trojan://p@a.example.com:443#TrojanCopy', source: 2),
        candidate('vless://uuid1@a.example.com:443#One', source: 2),
        candidate('vless://uuid2@a.example.com:443#Two', source: 2),
        candidate('vless://uuid3@b.example.com:443#Other', source: 2),
      ]);
      expect(result, hasLength(2));
      // Same source: preferred protocol (vless) survives.
      expect(result.first.protocol, 'vless');
    });

    test('trusted source copy wins over protocol preference', () {
      final result = dedupe([
        candidate('vless://u@a.example.com:443#Untrusted', source: 2),
        candidate('trojan://p@a.example.com:443#Trusted', source: 0),
      ]);
      expect(result.single.name, 'Trusted');
    });
  });

  group('orderForStage2', () {
    ScreenResult alive(String link, int ms) =>
        ScreenResult(candidate(link), ScreenStatus.alive, ms);
    ScreenResult skipped(String link) =>
        ScreenResult(candidate(link), ScreenStatus.skipped);
    ScreenResult dead(String link) =>
        ScreenResult(candidate(link), ScreenStatus.dead);

    test('history first, alive by latency, UDP neutral, dead last', () {
      final ordered = orderForStage2(
        history: [candidate('vless://u@hist.example.com:443#Hist')],
        screened: [
          alive('vless://u@slow.example.com:443#Slow', 900),
          alive('vless://u@fast.example.com:443#Fast', 100),
          alive('vless://u@mid.example.com:443#Mid', 400),
          skipped('hysteria2://p@udp.example.com:443#Udp'),
          dead('vless://u@dead.example.com:443#Dead'),
        ],
      );
      final names = ordered.map((c) => c.name).toList();
      expect(names.first, 'Hist');
      expect(names.last, 'Dead');
      // Median alive latency is 400: Fast, Mid, then UDP, then Slow.
      expect(names.sublist(1, 5), ['Fast', 'Mid', 'Udp', 'Slow']);
    });

    test('history duplicate of a screened server appears once', () {
      final ordered = orderForStage2(
        history: [candidate('vless://other@a.example.com:443#Hist')],
        screened: [alive('vless://u@a.example.com:443#A', 100)],
      );
      expect(ordered, hasLength(1));
      expect(ordered.single.name, 'Hist');
    });

    test('UDP protocols are never screened out', () {
      expect(isUdpProtocol('hysteria2'), isTrue);
      expect(isUdpProtocol('tuic'), isTrue);
      expect(isUdpProtocol('wireguard'), isTrue);
      expect(isUdpProtocol('vless'), isFalse);
      expect(isUdpProtocol('ss'), isFalse);
    });
  });

  group('early connect + median ranking', () {
    test('shouldEarlyConnect thresholds', () {
      expect(shouldEarlyConnect(tested: 29, bestMs: 100), isFalse);
      expect(shouldEarlyConnect(tested: 30, bestMs: 250), isTrue);
      expect(shouldEarlyConnect(tested: 80, bestMs: 251), isFalse);
      expect(shouldEarlyConnect(tested: 80, bestMs: null), isFalse);
    });

    test('medianMs odd/even/empty', () {
      expect(medianMs([300, 100, 200]), 200);
      expect(medianMs([100, 201]), 151);
      expect(medianMs([]), isNull);
    });

    test('rankTopByMedian prefers stable over one lucky ping', () {
      final lucky = candidate('vless://u@lucky.example.com:443#Lucky');
      final stable = candidate('vless://u@stable.example.com:443#Stable');
      final rest = candidate('vless://u@rest.example.com:443#Rest');
      final ranked = rankTopByMedian(
        [
          LatencyResult(candidate: lucky, success: true, pingMs: 90),
          LatencyResult(candidate: stable, success: true, pingMs: 180),
          LatencyResult(candidate: rest, success: true, pingMs: 500),
        ],
        samplesByLink: {
          lucky.link: [90, 900, 1100],
          stable.link: [180, 190, 175],
          rest.link: [500],
        },
      );
      expect(ranked.map((r) => r.candidate.name), ['Stable', 'Rest', 'Lucky']);
    });
  });

  group('history merge', () {
    HistoryEntry entry(String link, int ping, int at) =>
        HistoryEntry(link: link, name: 'n', pingMs: ping, updatedAtMs: at);

    test('newest copy wins, stale dropped, capped at 20', () {
      const now = 100 * 24 * 3600 * 1000;
      final merged = mergeHistory(
        [
          entry('vless://u@a.example.com:443#A', 300, now - 1000),
          entry(
            'vless://u@stale.example.com:443#S',
            100,
            now - historyMaxAge.inMilliseconds - 1,
          ),
        ],
        [entry('vless://u2@a.example.com:443#A2', 150, now)],
        nowMs: now,
      );
      expect(merged, hasLength(1));
      expect(merged.single.pingMs, 150);

      final many = mergeHistory(const [], [
        for (var i = 0; i < 30; i++)
          entry('vless://u@h$i.example.com:443#H$i', 100 + i, now - i),
      ], nowMs: now);
      expect(many, hasLength(maxHistoryEntries));
      expect(many.first.link, contains('h0.example.com'));
    });

    test('faster history servers sort first; old JSON still parses', () {
      const now = 100 * 24 * 3600 * 1000;
      final merged = mergeHistory(const [], [
        HistoryEntry(
          link: 'vless://u@slow.example.com:443#Slow',
          name: 'Slow',
          pingMs: 100,
          updatedAtMs: now,
          downloadSpeedBps: 60000,
        ),
        HistoryEntry(
          link: 'vless://u@fast.example.com:443#Fast',
          name: 'Fast',
          pingMs: 300,
          updatedAtMs: now - 1000,
          downloadSpeedBps: 900000,
        ),
        HistoryEntry(
          link: 'vless://u@unknown.example.com:443#Unknown',
          name: 'Unknown',
          pingMs: 50,
          updatedAtMs: now,
        ),
      ], nowMs: now);
      expect(merged.map((e) => e.name), ['Fast', 'Slow', 'Unknown']);

      // Pre-v2.2 stored JSON has no downloadSpeedBps field.
      final legacy = HistoryEntry.fromJson({
        'link': 'vless://u@a.example.com:443#A',
        'name': 'A',
        'pingMs': 120,
        'updatedAtMs': now,
      });
      expect(legacy, isNotNull);
      expect(legacy!.downloadSpeedBps, isNull);
      expect(
        HistoryEntry.fromJson(merged.first.toJson())!.downloadSpeedBps,
        900000,
      );
    });

    test('history entry becomes a top-priority candidate', () {
      final c = entry(
        'hysteria2://p@a.example.com:443#Hy',
        120,
        0,
      ).toCandidate(0);
      expect(c.protocol, 'hysteria2');
      expect(c.sourcePriority, -1);
    });
  });

  group('traffic verification', () {
    test('only a successful download with bytes moved counts', () {
      expect(
        isTrafficVerified(success: true, downloadSpeedBytesPerSecond: 1024),
        isTrue,
      );
      expect(
        isTrafficVerified(success: true, downloadSpeedBytesPerSecond: 0),
        isFalse,
      );
      expect(
        isTrafficVerified(success: false, downloadSpeedBytesPerSecond: 1024),
        isFalse,
      );
      expect(
        isTrafficVerified(success: false, downloadSpeedBytesPerSecond: 0),
        isFalse,
      );
    });

    test('attempts walk every profile in ranked order', () {
      expect(verificationAttemptOrder(8), [0, 1, 2, 3, 4, 5, 6, 7]);
      expect(verificationAttemptOrder(1), [0]);
      expect(verificationAttemptOrder(0), isEmpty);
    });

    test('speed verdict: accept fast immediately, else keep testing', () {
      // 1.5 Mbps = 187500 B/s.
      expect(
        speedVerdict(
          measuredBps: [10000, speedAcceptBps],
          totalProfiles: 8,
          secondRoundAvailable: true,
        ),
        SpeedVerdict.acceptNow,
      );
      expect(
        speedVerdict(
          measuredBps: [10000, 0],
          totalProfiles: 8,
          secondRoundAvailable: true,
        ),
        SpeedVerdict.keepTesting,
      );
    });

    test('speed verdict: whole group below minimum tries round two', () {
      final slow = List.filled(8, 30000); // 240 kbps each
      expect(
        speedVerdict(
          measuredBps: slow,
          totalProfiles: 8,
          secondRoundAvailable: true,
        ),
        SpeedVerdict.secondRound,
      );
      // No round left: settle for the fastest that moved bytes.
      expect(
        speedVerdict(
          measuredBps: slow,
          totalProfiles: 8,
          secondRoundAvailable: false,
        ),
        SpeedVerdict.acceptBest,
      );
    });

    test('speed verdict: at/above minimum accepts best, dead fails', () {
      final usable = [10000, speedMinimumBps, 20000];
      expect(
        speedVerdict(
          measuredBps: usable,
          totalProfiles: 3,
          secondRoundAvailable: true,
        ),
        SpeedVerdict.acceptBest,
      );
      expect(
        speedVerdict(
          measuredBps: const [0, 0, 0],
          totalProfiles: 3,
          secondRoundAvailable: true,
        ),
        SpeedVerdict.secondRound,
      );
      expect(
        speedVerdict(
          measuredBps: const [0, 0, 0],
          totalProfiles: 3,
          secondRoundAvailable: false,
        ),
        SpeedVerdict.fail,
      );
      expect(fastestSpeedIndex([0, 500, 900, 900]), 2);
      expect(fastestSpeedIndex([0, 0]), isNull);
    });

    test('verified server leads the saved group', () {
      expect(verifiedFirst(['a', 'b', 'c', 'd'], 2), ['c', 'a', 'b', 'd']);
      expect(verifiedFirst(['a', 'b'], 0), ['a', 'b']);
      expect(verifiedFirst(['a', 'b'], 5), ['a', 'b']);
    });
  });
}
