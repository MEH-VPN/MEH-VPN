import 'package:material_ui/material_ui.dart';
import 'package:sing_box/sing_box.dart';

import 'config_pipeline.dart' show flagOf;
import 'meh_controller.dart';
import 'platform_support.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  if (vpnPlatformSupported) {
    try {
      await SingBox.instance.initialize(
        const SingBoxOptions(
          android: SingBoxAndroidOptions(
            notificationChannelName: 'مه',
            notificationTitle: 'مه',
            notificationContent: 'وصل شدی',
            stopActionTitle: 'قطع کن',
            notificationIcon: 'ic_vpn',
            sessionName: 'Meh',
          ),
          ios: SingBoxIosOptions(profileName: 'Meh'),
        ),
      );
    } on Object {
      // The UI still opens; tapping the button reports the problem.
    }
  }
  runApp(const MehApp());
}

class MehApp extends StatelessWidget {
  const MehApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'مه',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        brightness: Brightness.dark,
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF2DD4BF),
          brightness: Brightness.dark,
        ),
        scaffoldBackgroundColor: const Color(0xFF0B1220),
        useMaterial3: true,
        fontFamily: 'Vazirmatn',
      ),
      home: const Directionality(
        textDirection: TextDirection.rtl,
        child: MehHomePage(),
      ),
    );
  }
}

class MehHomePage extends StatefulWidget {
  const MehHomePage({super.key});

  @override
  State<MehHomePage> createState() => _MehHomePageState();
}

class _MehHomePageState extends State<MehHomePage> {
  final MehController _controller = MehController();

  @override
  void initState() {
    super.initState();
    _controller.listen();
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 480),
            child: AnimatedBuilder(
              animation: _controller,
              builder: (context, _) {
                final phase = _controller.phase;
                final connected = phase == MehPhase.connected;
                final busy = _controller.isBusy;
                return Column(
                  children: [
                    const SizedBox(height: 48),
                    const Text(
                      'مه',
                      style: TextStyle(
                        fontSize: 44,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'یک دکمه، بهترین سرور',
                      style: TextStyle(
                        fontSize: 15,
                        color: Colors.white.withValues(alpha: 0.6),
                      ),
                    ),
                    const Spacer(),
                    _PowerButton(
                      connected: connected,
                      busy: busy,
                      progress: _controller.testTotal > 0
                          ? _controller.testedCount / _controller.testTotal
                          : null,
                      onTap: busy ? null : _controller.toggle,
                    ),
                    const SizedBox(height: 28),
                    Text(
                      switch (phase) {
                        MehPhase.connected => 'قطع کن',
                        MehPhase.searching => 'در حال پیدا کردن بهترین سرور…',
                        MehPhase.connecting => 'در حال اتصال…',
                        MehPhase.failed => 'دوباره تلاش کن',
                        MehPhase.disconnected => 'وصل شو',
                      },
                      style: const TextStyle(
                        fontSize: 20,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 10),
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 32),
                      child: Text(
                        _detailLine(),
                        textAlign: TextAlign.center,
                        style: TextStyle(
                          fontSize: 14,
                          height: 1.6,
                          color: Colors.white.withValues(alpha: 0.65),
                        ),
                      ),
                    ),
                    const Spacer(),
                    Padding(
                      padding: const EdgeInsets.fromLTRB(24, 0, 24, 24),
                      child: Text(
                        'سرورها عمومی‌ان؛ برای کارهای بانکی و حساس ازش استفاده نکن',
                        textAlign: TextAlign.center,
                        style: TextStyle(
                          fontSize: 12,
                          color: Colors.white.withValues(alpha: 0.4),
                        ),
                      ),
                    ),
                  ],
                );
              },
            ),
          ),
        ),
      ),
    );
  }

  String _detailLine() {
    final controller = _controller;
    if (controller.phase == MehPhase.connected) {
      final name = controller.activeServerName;
      final flag = name == null ? null : flagOf(name);
      final ping = controller.activePingMs;
      final parts = <String>[
        ?flag,
        if (name != null && name.isNotEmpty) name,
        if (ping != null) 'پینگ $ping میلی‌ثانیه',
      ];
      return parts.isEmpty ? controller.statusText : parts.join('  •  ');
    }
    if (controller.phase == MehPhase.searching && controller.testTotal > 0) {
      return '${controller.statusText}\n'
          '${controller.testedCount} از ${controller.testTotal} سرور تست شد';
    }
    return controller.statusText;
  }
}

class _PowerButton extends StatelessWidget {
  const _PowerButton({
    required this.connected,
    required this.busy,
    required this.progress,
    required this.onTap,
  });

  final bool connected;
  final bool busy;
  final double? progress;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    const size = 208.0;
    final color = connected ? const Color(0xFF2DD4BF) : const Color(0xFF38BDF8);
    return Semantics(
      button: true,
      label: connected ? 'قطع اتصال' : 'اتصال',
      child: GestureDetector(
        onTap: onTap,
        child: SizedBox(
          width: size,
          height: size,
          child: Stack(
            alignment: Alignment.center,
            children: [
              SizedBox(
                width: size,
                height: size,
                child: CircularProgressIndicator(
                  value: busy ? progress : (connected ? 1 : 0),
                  strokeWidth: 5,
                  color: color,
                  backgroundColor: Colors.white.withValues(alpha: 0.08),
                ),
              ),
              AnimatedContainer(
                duration: const Duration(milliseconds: 350),
                width: size - 36,
                height: size - 36,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  color: color.withValues(alpha: connected ? 0.22 : 0.12),
                  border: Border.all(color: color, width: 2),
                  boxShadow: [
                    BoxShadow(
                      color: color.withValues(alpha: connected ? 0.45 : 0.2),
                      blurRadius: connected ? 44 : 24,
                      spreadRadius: 2,
                    ),
                  ],
                ),
                child: Icon(
                  Icons.power_settings_new_rounded,
                  size: 84,
                  color: color,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
