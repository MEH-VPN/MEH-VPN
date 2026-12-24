import 'dart:io' show Platform;

bool get vpnPlatformSupported => Platform.isAndroid || Platform.isIOS;
