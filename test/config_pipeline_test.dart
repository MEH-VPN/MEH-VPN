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
}
