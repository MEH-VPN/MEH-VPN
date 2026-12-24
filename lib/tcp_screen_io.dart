import 'dart:async';
import 'dart:io';

import 'config_pipeline.dart';

/// TCP-connects to each candidate's endpoint, [concurrency] at a time.
///
/// UDP protocols and unparseable endpoints are never eliminated: they
/// come back [ScreenStatus.skipped]. A failed connect is only a
/// ranking signal, not proof the proxy is dead — stage 2 decides.
Future<List<ScreenResult>> screenCandidates(
  List<ServerCandidate> candidates, {
  int concurrency = 128,
  Duration timeout = const Duration(milliseconds: 1500),
}) async {
  final results = List<ScreenResult?>.filled(candidates.length, null);
  var next = 0;

  Future<void> worker() async {
    while (next < candidates.length) {
      final index = next++;
      results[index] = await _screenOne(candidates[index], timeout);
    }
  }

  final workers = concurrency < candidates.length
      ? concurrency
      : candidates.length;
  await Future.wait([for (var i = 0; i < workers; i++) worker()]);
  return [for (final result in results) result!];
}

Future<ScreenResult> _screenOne(
  ServerCandidate candidate,
  Duration timeout,
) async {
  if (isUdpProtocol(candidate.protocol)) {
    return ScreenResult(candidate, ScreenStatus.skipped);
  }
  final endpoint = endpointOf(candidate.link);
  if (endpoint == null) {
    return ScreenResult(candidate, ScreenStatus.skipped);
  }
  final stopwatch = Stopwatch()..start();
  Socket? socket;
  try {
    socket = await Socket.connect(
      endpoint.host,
      endpoint.port,
      timeout: timeout,
    );
    return ScreenResult(
      candidate,
      ScreenStatus.alive,
      stopwatch.elapsedMilliseconds,
    );
  } on Object {
    return ScreenResult(candidate, ScreenStatus.dead);
  } finally {
    socket?.destroy();
  }
}
