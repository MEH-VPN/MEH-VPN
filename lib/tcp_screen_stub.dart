import 'config_pipeline.dart';

/// Web: no raw sockets — pass everything through with neutral priority.
Future<List<ScreenResult>> screenCandidates(
  List<ServerCandidate> candidates, {
  int concurrency = 128,
  Duration timeout = const Duration(milliseconds: 1500),
}) async => [
  for (final candidate in candidates)
    ScreenResult(candidate, ScreenStatus.skipped),
];
