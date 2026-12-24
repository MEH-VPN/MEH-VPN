/// Stage-1 cheap screen: TCP-connect liveness for many candidates.
///
/// On IO platforms this really connects; on web (no sockets, no VPN)
/// every candidate passes through unscreened.
library;

export 'tcp_screen_stub.dart' if (dart.library.io) 'tcp_screen_io.dart';
